import SwiftUI

struct ReviewList:View {
    @ObservedObject var model:Model
    var body:some View {
        let s=model.snapshot
        let windows=s.windows.filter{ w in
            !w.expired && w.grant != nil && (w.state=="ready" ||
                (["preparing","working"].contains(w.state) &&
                 s.jobs.contains{ $0.id==w.latest && ["running","dispatching"].contains($0.state) }))
        }
        if s.waiting==0 && windows.isEmpty {
            Blank(icon:"checkmark.shield",
                  title:L("No pending approvals", "暂无待处理请求"),
                  hint:L("New delegations, command approvals, sign-ins, and product decisions appear here.", "新的委托、命令授权、登录和产品决策会出现在这里。"))
        } else {
            ScrollView {
                LazyVStack(alignment:.leading,spacing:17){
                    Header(name:L("Approvals", "待处理"),
                           hint:L("All decisions take effect locally on this Mac. Verify target, source, and scope.", "所有决定只在 Mac 上生效。请核对目标、来源与操作范围。"))
                    ForEach(s.warnings){w in
                        VStack(alignment:.leading,spacing:10) {
                            Label(w.target+" · "+(w.expired && !s.online ? L("Expired, Host offline", "已到期，Host 离线") : w.title),systemImage:"exclamationmark.triangle")
                                .font(.headline).foregroundStyle(Color.amber)
                            if w.releaseRequest != nil {
                                Text(w.state=="unknown"
                                    ? L("Cleanup unverified (automatic retries stopped)", "回收结果待核实（已停止自动重试）")
                                    : w.was_ready==true
                                        ? L("Active window cleanup failed; resource state unverified", "已就绪窗口回收失败，资源状态未核实")
                                        : w.elevated==true
                                            ? L("Dedicated scope was enabled; cleanup unverified", "已启用专用授权，回收未核实")
                                            : L("Cleanup unverified; target remains reserved", "回收未核实，项目仍被占用")).font(.headline)
                                Text(L("No task is running and no automatic retry is scheduled. DSH can still verify cleanup, or you can keep the failure record and release the local reservation to unblock future delegations.",
                                       "没有任务在运行，也不会自动重试。可让 DSH 继续核验回收；若你已核对现状或接受风险，可保留失败记录并解除本机占用，以允许后续委托。"))
                            } else if let reason=w.releaseBlockerText {
                                Text(verbatim:reason)
                            } else {
                                Text(w.state=="failed"
                                    ? L("Cleanup incomplete. DSH can request cleanup verification on this window.", "回收未完成。DSH 可关联原窗口再次发起核验与回收，必要时在这里批准。")
                                    : L("Temporary resources may still be running. Keep Host online and let DSH inspect or retry cleanup.", "临时资源可能仍在运行。请确认后台在线，让 DSH 查询这笔委托并核对或重试回收。"))
                            }
                            Text(verbatim:L("Window ", "窗口 ")+w.id).font(.caption.monospaced()).textSelection(.enabled)
                            if s.jobs.contains(where:{$0.id==w.latest}) {
                                Button(w.releaseRequest != nil ? L("View latest result", "查看上一笔结果"):L("View job", "查看任务")){
                                    model.search="";model.select(w.latest);model.page = .jobs
                                }.buttonStyle(.link)
                            }
                            if w.releaseRequest != nil {
                                WindowRelease(w:w){model.invoke($0)}
                                    .disabled(model.busy || !model.health.isEmpty || !model.snapshot.integrated)
                            }
                        }.panel()
                    }
                    ForEach(s.pending){r in
                        ReviewCard(model:model,r:r).id(r.nonce)
                    }
                    ForEach(s.candidates){g in
                        if let candidate=g.candidate,let current=g.bindings.first(where:{$0.alias==candidate.alias}) {
                            ToolChangeCard(g:g,current:current,candidate:candidate,blocked:s.changeBlocker(g)) {model.invoke($0)}
                                .disabled(model.busy || !model.health.isEmpty)
                                .id(candidate.id)
                        }
                    }
                    ForEach(windows){w in
                        if let g=s.grants.first(where:{$0.target==w.target && $0.id==w.grant}) {
                            WindowPermissions(model:model,w:w,g:g).id(w.latest+g.id)
                        }
                    }
                    ForEach(s.jobs.filter(\.paused)){j in
                        PausedCard(model:model,j:j).id(j.id+String(j.seq))
                    }
                }.padding(24)
            }
        }
    }
}

struct ToolChangeCard:View {
    let g:Grant
    let current:ToolBinding
    let candidate:ToolCandidate
    let blocked:String?
    let send:([String:Any])->Void
    func program(_ title:String,_ path:String,_ identity:String)->some View {
        VStack(alignment:.leading,spacing:4){
            Text(verbatim:title).font(.callout.bold())
            Text(verbatim:path).font(.callout.monospaced()).textSelection(.enabled).fixedSize(horizontal:false,vertical:true)
            Text(verbatim:L("Identity  ", "文件标识　")+identity).font(.caption.monospaced()).foregroundStyle(.secondary).textSelection(.enabled)
        }
    }
    var body:some View {
        VStack(alignment:.leading,spacing:11){
            Label(L("Replace binary · ", "更换程序 · ")+candidate.alias,systemImage:"arrow.triangle.2.circlepath").font(.headline)
            Text(verbatim:g.project+" · "+g.target+" · "+current.credentialLabel).font(.callout).textSelection(.enabled)
            program(L("Current binary", "原授权程序"),current.executable,candidate.original)
            program(L("Candidate binary", "候选程序"),candidate.executable,candidate.identity)
            Text(verbatim:"SHA-256  "+candidate.sha256).font(.caption.monospaced()).textSelection(.enabled)
            if !current.variable.isEmpty {
                Text(verbatim:L("Env var  ", "凭据变量　")+current.variable).font(.callout.monospaced())
            }
            Text(verbatim:g.windowOnly(current.alias) ? L("Window-only scope. ", "仅在批准的窗口内可用。")+g.authority(elevated:true) : g.brief)
                .font(.callout).textSelection(.enabled).fixedSize(horizontal:false,vertical:true)
            if let label=g.cleanupLabel(current.alias) {Text(verbatim:label).font(.callout)}
            Text(L("When approved, the new binary receives the same credential source. Alias, scope, and cleanup rules stay unchanged. A new grant ID is issued and remembered permits are cleared.",
                   "新程序获准调用时可使用原凭据。别名、凭据来源、窗口范围和回收要求不变。更换后生成新授权编号，原来记住的许可失效。旧程序文件保留。"))
                .foregroundStyle(.secondary).font(.callout).fixedSize(horizontal:false,vertical:true)
            if let blocked {Caution(text:blocked)}
            HStack {
                Button(L("Keep current", "保留原程序"),role:.cancel){send(candidate.decision(g,approve:false))}
                Spacer()
                if blocked==nil {
                    Button(L("Confirm replacement", "确认更换程序")){send(candidate.decision(g,approve:true))}
                        .tint(.sea)
                }
            }
        }.panel()
    }
}

struct WindowRelease:View {
    let w:TestWindow
    let send:([String:Any])->Void
    @State private var reviewed:TestWindow?
    var body:some View {
        if let reviewed {
            VStack(alignment:.leading,spacing:10) {
                if reviewed==w,let request=reviewed.releaseRequest {
                    Text(L("Release local window reservation for \(reviewed.target)?", "在本机解除 "+reviewed.target+" 的窗口占用？")).font(.headline)
                    Text(verbatim:L("Window ", "窗口 ")+reviewed.id+L(" · Latest ", " · 最新投递 ")+reviewed.latest).font(.caption.monospaced()).textSelection(.enabled)
                    if reviewed.was_ready==true {
                        Text(L("This window previously served a live temporary environment.", "本窗口曾就绪并对外提供过临时环境。")).fontWeight(.semibold)
                    }
                    if reviewed.elevated==true {
                        Text(L("Dedicated window scope was enabled; external side effects cannot be ruled out.", "本窗口曾启用窗口专用授权，不能排除执行期间产生过外部变更。"))
                            .fontWeight(.semibold)
                    }
                    if reviewed.state=="unknown" {
                        Text(L("The latest cleanup outcome is unknown; resource state remains unverified.", "最近一次回收结果不明，资源状态仍未核实。")).fontWeight(.semibold)
                    }
                    Caution(text:L("Releasing only frees the local target slot and clears the warning. It does not mark cleanup verified, delete history, or clean cloud resources. Window permits are revoked.",
                                   "解除占用只释放本机目标名额并移出「待处理」提醒，不会把未核实改成成功，也不会删除任何历史记录、恢复文件或云端资源。已记住的本窗口临时许可将被撤销，解除后不再自动重试，也不会授权新窗口。"))
                    HStack {
                        Button(L("Cancel", "取消"),role:.cancel){self.reviewed=nil}
                        Spacer()
                        Button(L("Confirm release", "确认解除占用"),role:.destructive){
                            self.reviewed=nil
                            send(request)
                        }
                    }
                } else {
                    Caution(text:L("Window or verification evidence changed. Re-check the latest result.", "窗口或核验证据已变化。请重新查看上一笔结果。"))
                    Button(L("Back", "返回")){self.reviewed=nil}
                }
            }
        } else if w.releaseRequest != nil {
            Button(L("Keep failure record & release slot", "保留失败记录，解除占用")){reviewed=w}
        }
    }
}

private struct WindowAuthority:View {
    let g:Grant
    var elevated=false
    var heading:String?
    var body:some View {
        VStack(alignment:.leading,spacing:6) {
            HStack(alignment:.firstTextBaseline) {
                Text(heading ?? (elevated ? L("Window scope", "本窗口授权") : L("Default project scope", "项目默认授权"))).font(.headline)
                // Keep one selectable ID while emphasizing its short form.
                (Text(verbatim:String(g.id.prefix(12))).bold()
                 + Text(verbatim:String(g.id.dropFirst(12))).foregroundColor(.secondary))
                    .font(.caption.monospaced()).textSelection(.enabled)
                    .help(L("Select to copy full grant ID", "选中可复制完整授权编号"))
            }
            Text(verbatim:g.authority(elevated:elevated)).font(.callout).textSelection(.enabled)
                .fixedSize(horizontal:false,vertical:true)
        }
    }
}

struct WindowPermissions:View {
    @ObservedObject var model:Model
    let w:TestWindow
    let g:Grant
    @State private var task=false
    @State private var selected=Set<String>()
    @State private var confirm=false
    var elevated:Bool {w.matches(g) && w.elevated==true}
    var accepted:Bool {g.remember || g.window_task==true}
    var available:[ToolBinding] {
        g.bindings.filter { b in
            (elevated || !g.windowOnly(b.alias)) && b.trusted != true && b.window_tool != true &&
            !model.snapshot.pending.contains{$0.job==w.latest && $0.alias==b.alias}
        }
    }
    var tools:[String] {available.map(\.alias).filter{selected.contains($0)}}
    var includeTask:Bool {task && !accepted}
    var names:[String] {(includeTask ? [L("Follow-up delegations & cleanup", "后续委托与回收")]:[]) + tools}
    var sourceLabel:String {
        let rev=String((w.revision ?? "").prefix(12))
        return [g.project,rev,g.repository ?? ""].joined(separator:" · ")
    }
    var explanation:String {
        let head=g.target+" · "+String(w.id.prefix(8))
        return head+"\n"+names.joined(separator:", ")+"\n"+L("Tools use the bound account's actual permissions. Revocable in Grants.", "工具将使用所绑定账号的实际权限。可在项目授权撤销。")
    }
    func approveSelection() {
        guard !names.isEmpty,let revision=w.revision else {return}
        let request:[String:Any]=["action":"window_permit","id":w.id,"latest":w.latest,"grant":g.id,"target":g.target,
                          "revision":revision,"task":includeTask,"tools":tools,"confirm":true]
        model.invoke(request){
            task=false
            selected=[]
        }
    }
    var body:some View {
        panelContent.panel(20)
            .alert(L("Allow selected items for this window only?", "仅在这个窗口允许所选项？"),isPresented:$confirm) {
                Button(L("Cancel", "取消"),role:.cancel){}
                Button(L("Confirm", "确认允许")){approveSelection()}
            } message: {Text(verbatim:explanation)}
    }
    var panelContent:some View {
        VStack(alignment:.leading,spacing:10) {
            HStack {
                Label(L("Window permissions", "本窗口许可"),systemImage:"clock").font(.headline)
                Badge(title:g.target)
                Text(String(w.id.prefix(8))).font(.caption.monospaced())
                Spacer()
                Text(w.title).foregroundStyle(.secondary)
            }
            Text(verbatim:sourceLabel).textSelection(.enabled)
            WindowAuthority(g:g,elevated:elevated)
            if g.hasWindowBrief {
                Text(elevated
                     ? L("Reverts to default project scope after window closes.", "本窗口关闭后恢复项目默认授权。")
                     : L("Dedicated scope not enabled for this window; adding tools does not expand scope.", "本次开窗未启用专用授权。补选工具不能扩大操作范围。"))
                    .font(.callout).foregroundStyle(.secondary)
            }
            if accepted {
                Label(L("Follow-up delegations & cleanup allowed", "后续委托与回收已允许"),systemImage:"checkmark.circle.fill").foregroundStyle(Color.sea)
            } else {
                Toggle(L("Allow follow-up delegations & cleanup in this window", "允许本窗口后续委托与回收"),isOn:$task)
                Text(L("Covers continuation, bounded extension, and expiry cleanup. Otherwise each turn requires approval.", "包括继续处理、限额内延期和到期回收。未选时，每笔新委托都需确认。"))
                    .font(.callout).foregroundStyle(.secondary)
            }
            permissionRows
            controlRow
        }
    }
    var permissionRows:some View {
            ForEach(g.bindings){b in
                if g.windowOnly(b.alias) && !elevated {
                    Text(b.alias+L(" · Dedicated scope not enabled", " · 未启用窗口专用授权")).foregroundStyle(.secondary)
                } else if b.trusted==true || b.window_tool==true {
                    Label(b.alias+" · "+b.permission,systemImage:"checkmark.circle.fill").foregroundStyle(Color.sea)
                } else if available.contains(where:{$0.alias==b.alias}) {
                    Toggle(isOn:Binding(get:{selected.contains(b.alias)},set:{yes in
                        if yes {selected.insert(b.alias)} else {selected.remove(b.alias)}
                    })) {
                        Text(verbatim:b.alias+" · "+b.credentialLabel)
                    }.help(b.executable)
                } else {Text(b.alias+L(" · Review in the request above", " · 请在上方请求中单独审阅")).foregroundStyle(.secondary)}
            }
    }
    @ViewBuilder var controlRow:some View {
            Text(L("Allowing a tool skips per-call prompts within this window. Tools may take different arguments within the scope above.", "允许工具只免去本窗口内的逐次询问。工具可以接受不同参数，Host 仍须遵守上面的操作范围。"))
                .font(.callout).foregroundStyle(.secondary)
            if !accepted || !available.isEmpty {
                Button(L("Allow selected…", "允许所选项…")){confirm=true}.buttonStyle(.borderedProminent).tint(.sea)
                    .disabled(names.isEmpty || model.busy || !model.health.isEmpty || !model.snapshot.online || w.expired)
            }
    }
}

// Render a single Host offer. Never let the operator accidentally choose
// a lesser scope for a task that requires dedicated window or production permissions.
struct WindowConsent:View {
    let r:Request
    let review:WindowReview
    let send:([String:Any])->Void

    var body:some View {
        VStack(alignment:.leading,spacing:12) {
            if case .required(let a)=review {
                summary(a)
            } else if case .production(let p)=review {
                productionSummary(p)
            } else {
                Caution(text:L("Cannot verify scope, tools, or packet version. Refresh and check App/Host versions, or deny.", "无法核对本次授权范围、工具或请求版本。请刷新并核对 App 与 Host 版本，仍不匹配时可拒绝本次请求。"))
            }
            HStack {
                Button(L("Deny", "拒绝"),role:.destructive){send(r.answer("deny"))}.tint(.gray)
                Spacer()
                if case .required(let a)=review {
                    Button(a.title){
                        send(a.payload)
                    }.tint(.sea)
                } else if case .production(let p)=review {
                    Button(p.title){
                        send(p.payload)
                    }.tint(.amber)
                }
            }.controlSize(.large)
        }
    }

    private func productionSummary(_ p:WindowReview.ProductionAuthorization)->some View {
        VStack(alignment:.leading,spacing:10) {
            Label(L("Production Change Approval · Single Run Only", "生产变更审批 · 仅限本次委托"),systemImage:"exclamationmark.shield.fill")
                .font(.headline).foregroundStyle(Color.amber)
            Text(L("Once approved, Host executes preflight, backup, changes, verification, or in-scope rollback autonomously for this single delegation. No long-term permission is saved.",
                   "批准后，Host 将在本次委托内自主执行预检、备份、变更、核验或授权范围内的回滚。本许可仅对这一次委托有效，不记住长期权限，结束后自动失效。"))
            WindowAuthority(g:p.grant,elevated:false,heading:L("Production grant scope", "生产授权范围"))
            Text(p.tools.isEmpty
                 ? L("No pre-approved tools for this run", "本次不预先批准工具")
                 : L("Tools approved with this run (\(p.tools.count))", "本次一并批准的工具（\(p.tools.count)）")).font(.headline)
            ForEach(p.tools){b in
                VStack(alignment:.leading,spacing:2) {
                    Text(verbatim:b.alias+" · "+b.credentialLabel).textSelection(.enabled)
                    Text(verbatim:b.executable).font(.caption.monospaced()).foregroundStyle(.secondary).textSelection(.enabled)
                }
            }
            if p.tools.contains(where: {$0.source=="op"}) {
                Text(L("Host checks 1Password field readability before starting Codex and pauses if action is needed. Values are never saved.",
                       "批准后先检查上述 1Password 字段能否读取。需要处理时会在启动 Codex 前暂停，不保存检查值。"))
                    .font(.callout).foregroundStyle(.secondary)
            }
            Text(L("Backups stay privately on this Mac ($MAIL_BACKUPS) and are never sent to DSH. Tools inherit their bound account permissions.",
                   "备份保存在 Mac 私有目录（$MAIL_BACKUPS），不随任务结束删除，也不回传给 DSH。工具可使用不同参数及绑定账号的实际权限。"))
                .font(.callout).foregroundStyle(.secondary)
            Caution(text:L("Targets production. Confirm the exact Git commit, goal, and scope above before approving. Unknown outcomes never auto-retry.",
                           "此操作面向生产目标。请确认上方精确 Git 提交、变更目标与生产授权范围一致。结果不明时不会自动重试。"))
        }
    }

    private func summary(_ a:WindowReview.Authorization)->some View {
        let w=a.scope
        let names=Set(a.tools.map(\.alias))
        let allowed=a.grant.bindings.filter{!names.contains($0.alias) && ($0.trusted==true || $0.window_tool==true)}
        return VStack(alignment:.leading,spacing:10) {
            Label((a.recovery ? L("Cleanup & verification only", "仅核验与回收") : L("Window authorization", "本次开窗授权"))+" · "+String(w.id.prefix(8)),
                  systemImage:a.recovery ? "arrow.counterclockwise.circle" : "clock")
                .font(.headline).foregroundStyle(a.recovery ? Color.amber:Color.sea)
            if a.recovery {
                Text(L("Authorizes Host only to verify and clean up resources from the prior window. No redeployment or extension.",
                       "仅允许 Host 核验并回收上次窗口遗留的资源。下列授权仅适用于回收，不能重新部署、开窗或延期。"))
            } else {
                Text(L("Retains for \(w.minutes) min after ready (max \(w.max_minutes) min with extensions). Covers follow-ups, extensions, and cleanup.",
                       "就绪后保留 \(w.minutes) 分钟，含延期最多 \(w.max_minutes) 分钟。允许同一窗口内的后续委托、延期和回收。"))
            }
            WindowAuthority(g:a.grant,elevated:a.grant.hasWindowBrief,
                            heading:a.recovery ? L("Original scope · cleanup only", "原授权范围 · 仅限回收部分") : a.grant.hasWindowBrief ? L("Window scope", "本次操作范围") : L("Project scope", "项目授权范围"))
            if let pin=r.recovery_review {
                Label(L("Replacement read-only tools may only run `status`", "替代核验工具仅可查询 status，其他工具按回收授权执行"),systemImage:"magnifyingglass").font(.headline)
                Text(verbatim:pin.note).textSelection(.enabled)
            }
            Text(a.tools.isEmpty
                 ? L("No pre-approved tools", "本次不预先批准工具")
                 : L("Tools approved together (\(a.tools.count))", "一并批准的工具（\(a.tools.count)）")).font(.headline)
            ForEach(a.tools){b in
                VStack(alignment:.leading,spacing:2) {
                    Text(verbatim:b.alias+" · "+b.credentialLabel+(a.grant.cleanupLabel(b.alias).map{" · "+$0} ?? ""))
                        .textSelection(.enabled)
                    if let path=r.recovery_review?.readers[b.alias] {
                        Text(verbatim:L("Status only  ", "本次仅查询　")+path+" status").font(.caption.monospaced()).textSelection(.enabled)
                    } else {
                        Text(verbatim:b.executable).font(.caption.monospaced()).foregroundStyle(.secondary).textSelection(.enabled)
                    }
                }
            }
            if !a.recovery && a.grant.hasWindowBrief && a.tools.contains(where: {$0.source=="op"}) {
                Text(L("Checks 1Password field readability before launching Codex. Values are never saved.",
                       "批准后先检查上述 1Password 字段能否读取。需要处理时会在启动 Codex 前暂停，不保存检查值。"))
                    .font(.callout).foregroundStyle(.secondary)
            }
            if !allowed.isEmpty {
                Text(L("Other already-allowed tools: ", "已获许可的其他工具　")+allowed.map(\.alias).joined(separator:", "))
            }
            Text(L("Host Codex may run commands and access the network within this scope. Tools inherit bound account permissions.",
                   "Host Codex 可在上述范围内运行命令并联网。工具可使用不同参数及绑定账号的实际权限，缺少许可时另行询问。"))
                .font(.callout).foregroundStyle(.secondary)
            Caution(text:a.recovery
                ? L("Host verifies resources, runs cleanup, and returns evidence to DSH. Valid for this cleanup only.", "Host 负责核对资源、执行回收并向 DSH 返回证据。此许可仅限本次回收。")
                : L("DSH may request early close. Mac initiates cleanup on expiry (delayed if offline). Reverts to project scope after close.", "DSH 可提前要求回收。到期由 Mac 发起回收并向 DSH 返回证据，离线或等待许可会延迟。关窗后恢复项目默认授权。"))
        }
    }
}

struct ReviewCard:View {
    @ObservedObject var model:Model
    let r:Request
    @State private var token=""
    @State private var extended=""
    @State private var expanded=false
    var g:Grant? {model.snapshot.grants.first{$0.id==r.grant && $0.target==r.target}}
    var elevated:Bool {
        model.snapshot.windows.contains {
            $0.id==r.window?.id && $0.target==r.target && $0.grant==r.grant && $0.elevated==true
        }
    }
    var isTool:Bool {r.kind=="tool"}
    func caption(_ choice:String)->String {
        if r.kind=="credential" && choice=="once" {return L("Resolved, continue", "已处理，继续")}
        if r.window != nil && (isTool || r.kind=="task") {
            switch choice {
            case "once":return L("This call only", "仅本次调用")
            case "task":return L("This task only", "仅本任务")
            case "window":return L("Allow for window…", "本窗口内允许…")
            case "project":return L("Allow for project…", "项目长期允许…")
            default:break
            }
        }
        switch choice {
        case "once": return r.kind=="permissions" ? L("Allow this turn", "允许本轮") : r.kind=="token" ? L("Use once", "仅使用一次") : L("Allow once", "允许一次")
        case "task": return isTool ? L("Allow tool for task", "任务内允许此工具"):L("Approve task", "允许此任务")
        case "project":return isTool ? L("Allow tool for project…", "项目内允许此工具…"):L("Auto-approve project…", "自动接受此项目…")
        case "session":return L("Allow for session…", "允许本次会话…")
        default:return L("Deny", "拒绝")
        }
    }
    var review:WindowReview {WindowReview(r,grant:g)}
    var disabled:Bool {model.busy || !model.health.isEmpty || !model.snapshot.online || !model.snapshot.integrated}
    func decide(_ choice:String) {
        guard case .ordinary=review else {return}
        var request=r.answer(choice)
        if r.kind=="token" && choice != "deny" {request["token"]=token}
        token=""
        model.invoke(request)
    }
    var body:some View {
        let review=self.review
        VStack(alignment:.leading,spacing:13){
            HStack{
                Badge(title:r.target)
                Text(verbatim:r.title).font(.system(size:17,weight:.semibold))
                Spacer()
                Label(L("Expires ", "审批截止 ")+clockText(r.expires,full:true),systemImage:"clock").font(.callout).foregroundStyle(.secondary)
            }
            Label("agent-mail · Host "+model.snapshot.version+" · "+Bridge.signature,systemImage:"checkmark.shield")
                .font(.caption).foregroundStyle(.secondary).textSelection(.enabled)
            if let binding=g?.bindings.first(where:{$0.alias==r.alias}) {
                Text(verbatim:binding.alias+" · "+binding.executable).font(.caption.monospaced()).textSelection(.enabled)
            }
            if r.kind=="credential" {
                if let b=g?.bindings.first(where:{$0.alias==r.alias && $0.source=="op"}) {
                    Label(L("1Password · Vault › Item › Field", "1Password · 保险库 › 条目 › 字段"),systemImage:"key.horizontal").font(.callout).foregroundStyle(.secondary)
                    Text(verbatim:b.itemPath).font(.headline).textSelection(.enabled)
                    Text(L("Edit only in 1Password. Never send passwords or tokens to DSH.", "只在 1Password 中修改。不要把密码或令牌发给 DSH。")).font(.callout)
                }
            } else if let grant=g {
                HStack{
                    Text(verbatim:grant.project).fontWeight(.semibold)
                    Text(verbatim:grant.environment)
                    Text(grant.review=="auto" ? L("Codex auto-review", "Codex 自动审阅") : L("Manual review", "手动审阅"))
                    Text(grant.mcp==true ? L("MCP on", "MCP 已开启"):L("MCP off", "MCP 已关闭"))
                    Text(grant.share=="cell" ? L("Files shared", "可回传文件"):L("Report only", "仅回传报告"))
                    Spacer()
                    Button(L("View job", "查看任务")){model.search="";model.select(r.job);model.page = .jobs}.buttonStyle(.link)
                }
                if let repo=grant.repository,!repo.isEmpty {
                    Text(verbatim:repo+(grant.tracking=="origin" ? " · origin":"")).font(.caption.monospaced()).textSelection(.enabled)
                }
                if case .ordinary=review {
                    if grant.hasWindowBrief {
                        WindowAuthority(g:grant,elevated:elevated)
                    } else {
                        Text(verbatim:grant.brief).font(.callout).foregroundStyle(.secondary).textSelection(.enabled)
                    }
                }
                if !grant.domain.isEmpty {Text(verbatim:"*."+grant.domain).font(.callout.monospaced())}
                if case .ordinary=review,!grant.bindings.isEmpty {
                    Text(L("Tools · ", "工具许可 · ")+grant.bindings.map{b in
                        b.alias+" ("+(grant.windowOnly(b.alias) && !elevated ? L("window scope only", "仅限专用授权") : b.permission)+")"
                    }.joined(separator:", "))
                        .font(.callout)
                }
            }
            if case .ordinary=review, let w=r.window {
                HStack {
                    Label(w.title+L(" window · ", "临时窗口 · ")+String(w.id.prefix(8)),systemImage:"clock")
                    if w.action=="close" {Text(L("Verification & cleanup only", "仅核对和回收"))}
                    else if let end=w.expires_at {Text(L("Expires ", "")+clockText(end)+L("", " 到期"))}
                    else {Text(L("\(w.minutes) min (max \(w.max_minutes) min)", "就绪后 \(w.minutes) 分钟，含延期最多 \(w.max_minutes) 分钟"))}
                }.font(.callout).foregroundStyle(.secondary)
            }
            Divider()
            if r.kind != "token" && r.kind != "credential" {
                RequestSummaryBox(model:model,r:r)
            }
            Text(r.kind=="task" ? L("Raw DSH Request · Review Independently", "DSH 的请求 · 请独立审阅")
                 : r.kind=="credential" ? L("Recovery Action", "恢复操作")
                 : L("Raw Request", "本次请求的原文")).font(.headline)
            Text(verbatim:r.body).font(.system(size:13,design:r.kind=="task" ? .default:.monospaced))
                .lineSpacing(3).lineLimit(r.kind=="task" && !expanded ? 7:nil)
                .textSelection(.enabled).fixedSize(horizontal:false,vertical:true)
            if r.kind=="task" && (r.body.count>140 || r.body.filter{$0=="\n"}.count>=6) {
                Button(expanded ? L("Collapse", "收起"):L("Show full request (\(r.body.count) chars)", "展开委托全文（\(r.body.count) 字符）")){expanded.toggle()}.buttonStyle(.link)
            }
            if case .ordinary=review,r.choices.count<2 || r.choices.first != "deny" {
                Caution(text:L("Approval options could not be verified. Check Host version.", "本次请求缺少可核验的审批选项。请核对后台版本。"))
            } else if case .ordinary=review {
                ordinaryActions
            } else {
                WindowConsent(r:r,review:review){model.invoke($0)}
                    .buttonStyle(.borderedProminent).disabled(disabled)
            }
        }.panel(20)
        .alert(extended=="session" ? L("Expand to this Codex session?", "扩大到此 Codex 会话？")
               : extended=="window" ? L("Remember permission for this window?", "为本次窗口记住许可？")
               : L("Remember permission for this target?", "为此目标记住许可？"),
               isPresented:Binding(get:{!extended.isEmpty},set:{if !$0 {extended=""}}),presenting:extended){scope in
            Button(L("Cancel", "取消"),role:.cancel){}
            Button(L("Confirm", "确认允许")){decide(scope)}
        } message:{ _ in
            if extended=="window" {
                Text((isTool
                      ? L("Follow-up delegations in this window can call this tool with other arguments. ", "本窗口后续委托也能用其他参数调用此工具。")
                      : L("Follow-up delegations in this window will be auto-accepted (tools reviewed separately). ", "本窗口后续委托将自动接收，工具许可另行决定。"))
                     + L("Includes bounded extensions and expiry cleanup. Revocable in Grants.", "包括限额内延期和到期后的回收。关闭后失效，可在项目授权撤销。"))
            } else {
                Text(extended=="session"
                     ? L("This task's Codex session can reuse this permission.", "本次任务的 Codex 会话可以复用该权限。")
                     : isTool
                        ? L("Future tasks for this target can call this tool with other arguments and account permissions. Revocable in Grants.", "此目标以后的任务也能调用该工具，可更改参数并使用其实际账号权限。可从项目授权撤销。")
                        : L("Future delegations for this target (including new commits) will run automatically. Tools remain governed separately. Revocable in Grants.", "此目标下未来的委托，包括新提交的源码，将直接执行。工具仍按各自的授权处理。在项目授权中可以取消。"))
            }
        }
    }
    @ViewBuilder private var ordinaryActions:some View {
        if r.kind=="token" {
            SecureField(L("Paste token (used for this call only)", "粘贴令牌，仅传给本次调用"),text:$token).controlSize(.large)
        }
        if isTool {
            Caution(text:L("Tools may load project config, plugins, and subprocesses with this account's permissions. Remembered tools can be called with other arguments.", "工具可能加载项目配置、扩展和子进程。它们能使用该账号的实际权限。记住许可后，工作区内运行的代码也能用其他参数调用此工具。"))
        } else if r.kind=="task" {
            Caution(text:L("Allows Codex to run code in the task workspace and access the network. Extra permissions follow review mode; CLI logins are authorized separately.", "允许后，Codex 可以在任务目录运行代码并联网。额外权限按审阅模式处理。CLI 登录由你另行授权。"))
        } else if r.kind=="permissions" {
            Caution(text:L("Directory or network permissions apply across commands in this Codex turn.", "目录或网络权限适用于这轮 Codex 执行中的多条命令。"))
        }
        HStack{
            Button(L("Deny", "拒绝"),role:.destructive){decide("deny")}
            Spacer()
            ForEach(r.choices.filter{$0 != "deny" && $0 != r.choices[1] && !(r.kind=="permissions" && $0=="session")},id:\.self){c in
                Button(caption(c)){
                    if ["session","project","window"].contains(c) {
                        extended=c
                    } else {decide(c)}
                }
            }
            Button(caption(r.choices[1])){decide(r.choices[1])}
                .buttonStyle(.borderedProminent).tint(.sea)
                .disabled(g==nil || (r.kind=="token" && token.isEmpty))
        }.controlSize(.large).disabled(disabled)
    }
}

struct Caution:View {
    let text:String
    var body:some View {
        HStack(alignment:.top,spacing:8) {
            Image(systemName:"exclamationmark.triangle").foregroundStyle(Color.amber)
            Text(verbatim:text).font(.callout).fixedSize(horizontal:false,vertical:true)
        }.frame(maxWidth:.infinity,alignment:.leading).padding(10).background(Color.amber.opacity(0.09),in:RoundedRectangle(cornerRadius:8))
    }
}

private struct RequestSummaryBox:View {
    @ObservedObject var model:Model
    let r:Request
    var explanation:RequestExplanation? {model.explanations[r.nonce]}
    var loading:Bool {model.explaining.contains(r.nonce)}
    var error:String? {model.explainErrors[r.nonce]}
    var body:some View {
        VStack(alignment:.leading,spacing:9) {
            HStack(spacing:8) {
                Label(L("Decision Brief (AI)", "AI 决策简报"),systemImage:"sparkles")
                    .font(.callout.weight(.semibold)).foregroundStyle(Color.sea)
                if let exp=explanation, let m=exp.model, let e=exp.effort {
                    Text(verbatim:"\(m) · \(e)").font(.caption).foregroundStyle(.secondary)
                }
                Spacer()
                if loading {
                    ProgressView().controlSize(.small)
                    Text(L("Summarizing…", "正在提炼…")).font(.caption).foregroundStyle(.secondary)
                } else {
                    Button(explanation != nil ? L("Regenerate", "重新解读") : error != nil ? L("Retry", "重试") : L("Summarize", "生成简报")) {
                        model.explain(r,refresh:explanation != nil)
                    }.buttonStyle(.link).font(.caption)
                        .disabled(!model.snapshot.integrated || !model.health.isEmpty)
                }
            }
            if let exp=explanation {
                Text(verbatim:exp.decision)
                    .font(.system(size:14,weight:.semibold))
                    .textSelection(.enabled)
                    .fixedSize(horizontal:false,vertical:true)
                VStack(alignment:.leading,spacing:4) {
                    ForEach(Array(exp.actions.enumerated()),id:\.offset) { _, act in
                        HStack(alignment:.firstTextBaseline,spacing:6) {
                            Text("•").foregroundStyle(Color.sea).fontWeight(.bold)
                            Text(verbatim:act).font(.callout).textSelection(.enabled).fixedSize(horizontal:false,vertical:true)
                        }
                    }
                }
                summaryRow(L("Impact", "实际影响"),exp.impact)
                summaryRow(L("Watch out", "特别留意"),exp.watch_out)
                Text(L("Advisory only — verify against the raw request and grant scope below.", "仅供参考，不构成授权依据；实际权限与操作以原始请求和授权说明为准。"))
                    .font(.caption).foregroundStyle(.secondary)
            } else if let err=error {
                Text(verbatim:err).font(.callout).foregroundStyle(.secondary)
                    .fixedSize(horizontal:false,vertical:true)
            } else if loading {
                Text(L("Summarizing what you are about to approve locally (read-only). You can review or decide below right away.", "正在用本机只读模型提炼决策要点，不影响下方直接审阅或决定。"))
                    .font(.callout).foregroundStyle(.secondary)
                    .fixedSize(horizontal:false,vertical:true)
            }
        }
        .frame(maxWidth:.infinity,alignment:.leading)
        .padding(12)
        .background(Color.sea.opacity(0.06),in:RoundedRectangle(cornerRadius:10))
        .overlay(RoundedRectangle(cornerRadius:10).strokeBorder(Color.sea.opacity(0.20)))
        .onAppear { model.explain(r) }
        .onChange(of:r.nonce) { _,_ in model.explain(r) }
        .onChange(of:model.language) { _,_ in model.explain(r) }
    }
    private func summaryRow(_ title:String,_ text:String)->some View {
        HStack(alignment:.firstTextBaseline,spacing:8) {
            Text(verbatim:title).font(.caption.weight(.semibold)).foregroundStyle(.secondary).frame(width:68,alignment:.leading)
            Text(verbatim:text).font(.callout).textSelection(.enabled).fixedSize(horizontal:false,vertical:true)
        }
    }
}

struct PausedCard:View {
    @ObservedObject var model:Model
    let j:Job
    @State private var choice=""
    @State private var additional=7200
    var roadmap:Bool {j.code=="ROADMAP_REQUIRED"}
    var budget:Bool {j.code=="BUDGET_REQUIRED"}
    var delegated:Bool {model.snapshot.grants.contains(where:{$0.target==j.target})}
    var body:some View {
        VStack(alignment:.leading,spacing:13){
            HStack {
                Badge(title:j.target)
                Text(budget ? L("Additional time budget needed", "需要追加执行预算")
                     : roadmap ? L("Product decision needed", "产品决策")
                     : L("Sign-in required", "需要完成登录")).font(.headline)
                Spacer()
                Button(L("View job", "查看任务")){model.search="";model.select(j.id);model.page = .jobs}.buttonStyle(.link)
            }
            Text(verbatim:j.displayTitle).fontWeight(.medium).textSelection(.enabled)
            if !j.summary.isEmpty {Text(verbatim:j.summary).textSelection(.enabled)}
            if budget {
                if let work=j.work {
                    Text(L("Work item ", "工作事项 ")+String(work.id.prefix(8))+L(" · Time used ", " · 累计执行 ")+work.budgetText).font(.callout).monospacedDigit()
                    if work.goal != j.goal {Text(verbatim:L("Original goal: ", "原始目标　")+work.goal).textSelection(.enabled)}
                    Text(L("Extends time for this work item only. Tool permits and window deadlines stay unchanged.", "只增加这个事项的执行时间。工具授权和测试窗口有效期不变，到期回收仍照常安排。"))
                        .font(.callout).foregroundStyle(.secondary)
                    Picker(L("Add time", "追加时长"),selection:$additional){
                        ForEach([1800,3600,7200,14400],id:\.self){n in
                            Text(WorkItem.interval(n)).tag(n)
                        }
                    }.pickerStyle(.segmented)
                    HStack {
                        Button(L("Stop work", "停止本次工作"),role:.destructive){
                            model.invoke(["action":"cancel","id":j.id,"seq":j.seq,"confirm":true])
                        }
                        Spacer()
                        Button(L("Add \(WorkItem.interval(additional)) & continue", "追加 "+WorkItem.interval(additional)+" 并继续")){
                            model.invoke(["action":"resolve","id":j.id,"seq":j.seq,"choice":String(additional),"confirm":true])
                        }.buttonStyle(.borderedProminent).tint(.sea)
                    }.controlSize(.large).disabled(work.latest != j.id || work.status != "budget")
                } else {
                    Caution(text:L("Could not match original work item; cannot add budget.", "未能关联到原工作事项，暂不能追加预算。"))
                }
            } else {
                if roadmap && delegated {TextField(L("Product choice (never enter tokens or passwords)", "产品选择（请勿输入令牌或密码）"),text:$choice)}
                else if roadmap {Text(L("Complete the decision in your project, then confirm to continue.", "请先在项目中完成决策，再确认继续。"))}
                else {Text(L("Sign in to the required tool, then confirm so Host can resume.", "请先在对应工具中完成登录，确认后 Host 会恢复任务。")).foregroundStyle(.secondary)}
                Button(roadmap ? L("Submit & continue", "提交决策并继续"):L("Signed in, continue", "已登录，继续")){
                    model.invoke(["action":"resolve","id":j.id,"seq":j.seq,"choice":choice])
                }.controlSize(.large).buttonStyle(.borderedProminent).tint(.sea)
                    .disabled(roadmap && delegated && choice.trimmingCharacters(in:.whitespacesAndNewlines).isEmpty)
            }
        }.panel().disabled(model.busy || !model.health.isEmpty || !model.snapshot.integrated)
    }
}
