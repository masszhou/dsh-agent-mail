import SwiftUI
import ServiceManagement

struct Mark:View {
    var size:CGFloat=34
    var body: some View {
        Image(systemName:"paperplane.fill").font(.system(size:size*0.49,weight:.medium))
            .foregroundStyle(.white).frame(width:size,height:size)
            .background(LinearGradient(colors:[.sea,Color(red:0.03,green:0.31,blue:0.41)],startPoint:.topLeading,endPoint:.bottomTrailing),
                        in:RoundedRectangle(cornerRadius:size*0.28))
    }
}
struct Badge:View {
    let title:String
    var color:Color = .sea
    var body:some View {
        HStack(spacing:5) {
            Circle().fill(color).frame(width:6,height:6)
            Text(verbatim:title).font(.system(size:12,weight:.medium))
        }.foregroundStyle(color).padding(.horizontal,9).padding(.vertical,4)
        .background(color.opacity(0.10),in:Capsule()).fixedSize()
    }
}
extension View {
    func panel(_ padding:CGFloat=16) -> some View {
        self.padding(padding).frame(maxWidth:.infinity,alignment:.leading)
            .background(Color.pane,in:RoundedRectangle(cornerRadius:13))
            .overlay(RoundedRectangle(cornerRadius:13).strokeBorder(Color.thinLine))
    }
}
struct Header:View {
    let name:String, hint:String
    var body:some View {
        VStack(alignment:.leading,spacing:4){
            Text(verbatim:name).font(.system(size:22,weight:.semibold)).lineLimit(2)
            Text(verbatim:hint).font(.callout).foregroundStyle(.secondary)
        }.frame(maxWidth:.infinity,alignment:.leading)
    }
}
struct ShellView: View {
    @ObservedObject var model: Model
    @State private var stop=false
    var s:Snapshot {model.snapshot}
    var body:some View {
        let _ = model.language
        HStack(spacing:0){
            VStack(alignment:.leading,spacing:6) {
                HStack(spacing:9){
                    Mark()
                    Text("Agent Mail").font(.system(size:17,weight:.bold))
                }.padding(.top,19).padding(.bottom,26).padding(.leading,8)
                ForEach(Page.allCases,id:\.self){ p in
                    Button {
                        model.page=p
                    } label:{
                        HStack(spacing:11){
                            Image(systemName:p.icon).frame(width:18)
                            Text(p.title)
                            Spacer()
                            let count = p == .approvals ? s.waiting : (p == .grants ? s.grantIssues.count : 0)
                            if count>0 {
                                Text(String(count)).font(.caption.bold()).foregroundStyle(.white)
                                    .padding(.horizontal,7).padding(.vertical,2).background(Color.amber,in:Capsule())
                            }
                        }.font(.system(size:14,weight:model.page == p ? .semibold:.regular))
                            .foregroundStyle(model.page == p ? Color.sea:Color.primary)
                            .padding(.horizontal,11).frame(height:37)
                            .background(model.page == p ? Color.sea.opacity(0.12):.clear,in:RoundedRectangle(cornerRadius:9))
                            .contentShape(Rectangle())
                    }.buttonStyle(.plain)
                }
                Spacer()
                VStack(alignment:.leading,spacing:12){
                    HStack {Text("Mac Host").font(.headline); Spacer()
                        Circle().fill(!model.health.isEmpty ? Color.amber : (s.online ? Color.sea:.secondary)).frame(width:8,height:8)
                    }
                    Text(!model.health.isEmpty ? L("Disconnected", "无法连接") : s.workerSummary)
                        .font(.callout).foregroundStyle(.secondary)
                    Button {
                        if s.online {stop=true} else {model.invoke(["action":"start"])}
                    } label: {
                        Label(s.online ? L("Stop", "停止"):L("Start", "启动"),systemImage:s.online ? "stop.fill":"play.fill").frame(maxWidth:.infinity)
                    }.disabled(model.busy || (s.online && (!s.active.isEmpty || s.waitingForCell)) || !model.health.isEmpty || model.updated==nil || !s.integrated)
                        .controlSize(.large).help(L("Can only stop background service when idle", "只允许在空闲时停止后台"))
                    let appVersion=Bundle.main.object(forInfoDictionaryKey:"CFBundleShortVersionString") as? String ?? "—"
                    Text("App \(appVersion) · Host \(s.version)").font(.caption).foregroundStyle(.secondary)
                }.padding(.horizontal,9).padding(.bottom,18)
            }.padding(.horizontal,12).frame(width:181).background(.thinMaterial)
            Divider()
            VStack(spacing:0){
                if !model.health.isEmpty {
                    Label(model.health,systemImage:"exclamationmark.triangle").frame(maxWidth:.infinity).padding(10).background(Color.amber.opacity(0.13))
                }
                switch model.page {
                case .jobs: JobBrowser(model:model)
                case .approvals: ReviewList(model:model)
                case .grants: GrantList(model:model)
                case .policy: HostPolicyView(model:model)
                case .settings: Preferences(model:model)
                }
            }.frame(maxWidth:.infinity,maxHeight:.infinity).id(model.language.rawValue)
        }.frame(minWidth:980,minHeight:590).background(Color(nsColor:.windowBackgroundColor))
        .alert(L("Stop background service?", "暂停收件服务？"),isPresented:$stop){
            Button(L("Cancel", "取消"),role:.cancel){}
            Button(L("Stop", "停止"),role:.destructive){model.invoke(["action":"stop"])}
        } message:{
            Text(s.windows.isEmpty
                 ? L("New delegations will be received once the service starts again.", "新委托会在后台重新启动后接收。")
                 : L("Temporary environments still need verified cleanup. Stopping delays expiry cleanup until restart.", "还有临时环境尚未确认回收。停止后台会延迟到期回收，重新启动后才能继续。"))
        }
        .alert("Agent Mail",isPresented:Binding(get:{!model.problem.isEmpty},set:{if !$0 {model.problem=""}})) {
            Button(L("OK", "好")){model.problem=""}
        } message: {Text(verbatim:model.problem)}
    }
}
struct JobBrowser: View {
    @ObservedObject var model:Model
    var jobs:[Job] {
        let q=model.search.trimmingCharacters(in:.whitespacesAndNewlines)
        return model.snapshot.jobs.filter { job in
            let fields=[job.target,job.name,job.displayTitle,job.goal,job.id,job.caption,job.revision,job.work?.id ?? "",job.work?.goal ?? ""]
            return q.isEmpty || fields.joined(separator:" ").localizedCaseInsensitiveContains(q)
        }
    }
    var body:some View {
        HStack(spacing:0){
            VStack(spacing:0){
                HStack {
                    Text(L("Jobs", "任务")).font(.title2.bold())
                    Text(String(jobs.count)).font(.callout).foregroundStyle(.secondary)
                    Spacer()
                    Button {model.refresh(forceDetail:true)} label:{Image(systemName:"arrow.clockwise")}.buttonStyle(.plain).help(L("Refresh", "刷新"))
                }.padding(.horizontal,17).padding(.top,20)
                TextField(L("Search project, task, or ID", "搜索项目、委托或 ID"),text:$model.search).textFieldStyle(.roundedBorder)
                    .padding(14)
                Divider()
                ScrollView {
                    LazyVStack(spacing:5){
                        ForEach(jobs){ j in
                            Button {model.select(j.id)} label:{
                                VStack(alignment:.leading,spacing:6) {
                                    HStack(alignment:.firstTextBaseline,spacing:6){
                                        Text(verbatim:j.name).font(.caption.weight(.semibold)).foregroundStyle(.secondary).lineLimit(1)
                                        if j.target != j.name {
                                            Text(verbatim:"· "+j.target).font(.caption).foregroundStyle(.secondary).lineLimit(1)
                                        }
                                        Spacer(minLength:4)
                                        Text(verbatim:j.caption).font(.caption.bold()).foregroundStyle(j.color).fixedSize()
                                    }
                                    Text(verbatim:j.displayTitle).font(.system(size:13.5,weight:.medium)).lineLimit(2).multilineTextAlignment(.leading)
                                        .frame(maxWidth:.infinity,alignment:.leading)
                                    HStack{
                                        Text(String(j.id.prefix(8))).monospaced()
                                        Spacer()
                                        Text(clockText(j.started)).lineLimit(1)
                                    }.font(.caption).foregroundStyle(.secondary)
                                }.padding(11).background(j.id==model.selected ? Color.sea.opacity(0.115):Color.clear,in:RoundedRectangle(cornerRadius:10))
                                    .overlay(RoundedRectangle(cornerRadius:10).strokeBorder(j.id==model.selected ? Color.sea.opacity(0.4) : .clear))
                                    .contentShape(Rectangle())
                            }.buttonStyle(.plain)
                        }
                    }.padding(8)
                }
            }.frame(width:300).background(Color.pane.opacity(0.58))
            Divider()
            if let job=jobs.first(where:{$0.id==model.selected}){
                JobView(model:model,j:job).id(job.id)
            } else {
                Blank(icon:"tray",
                      title:jobs.isEmpty ? L("No matching jobs", "没有匹配的委托") : L("Select a job", "选择一笔任务"),
                      hint:L("Execution steps, exit codes, and cleanup records appear here.", "这里会显示执行步骤、退出码和回收记录。"))
            }
        }
    }
}
struct Blank:View {
    let icon:String,title:String,hint:String
    var body:some View {
        VStack(spacing:13) {
            Image(systemName:icon).font(.system(size:36,weight:.light)).foregroundStyle(Color.sea)
            Text(verbatim:title).font(.title2.weight(.medium))
            Text(verbatim:hint).foregroundStyle(.secondary).multilineTextAlignment(.center)
        }.padding(30).frame(maxWidth:.infinity,maxHeight:.infinity)
    }
}
struct JobView:View {
    @ObservedObject var model:Model
    let j:Job
    @State private var tab=0
    @State private var expanded=false
    @State private var copied=false
    @State private var cancelling=false
    var detail:Detail? { model.detail?.id==j.id ? model.detail : nil }
    var window:TestWindow? {
        model.snapshot.windows.first{$0.target==j.target && ($0.latest==j.id || $0.id==j.id)}
    }
    var body:some View {
        VStack(alignment:.leading,spacing:15) {
            HStack(alignment:.top) {
                Header(name:j.displayTitle,
                       hint:[j.name, j.target != j.name ? j.target : nil, clockText(j.started,full:true)].compactMap{$0}.joined(separator:"  ·  "))
                Badge(title:j.caption,color:j.color)
            }
            if detail?.released_unverified==true {
                Label(L("Local reservation released — cleanup unverified", "已解除占用，未确认回收"),systemImage:"exclamationmark.triangle")
                    .font(.headline).foregroundStyle(Color.amber)
            }
            HStack {
                Text(j.id).font(.caption.monospaced()).textSelection(.enabled).foregroundStyle(.secondary)
                Button {
                    NSPasteboard.general.clearContents()
                    NSPasteboard.general.setString(j.id,forType:.string);copied=true
                } label:{Image(systemName:copied ? "checkmark":"doc.on.doc")}.buttonStyle(.plain).help(L("Copy job ID", "复制任务 ID"))
                Spacer()
                if j.live || j.paused || ["CELL_INPUT_REQUIRED","CELL_CHECK_REQUIRED"].contains(j.code) {
                    Button(L("Cancel job", "取消任务"),role:.destructive){cancelling=true}
                        .disabled(model.busy || !model.health.isEmpty)
                        .alert(L("Cancel this delegation?", "取消当前委托？"),isPresented:$cancelling){
                            Button(L("Back", "返回"),role:.cancel){}
                            Button(L("Request cancel", "请求取消"),role:.destructive){
                                model.invoke(["action":"cancel","id":j.id,"seq":j.seq,"confirm":true])
                            }
                        } message:{Text(L("Already executed actions are not rolled back. Check cleanup records if cloud resources were created.", "这不会撤回已执行的操作。若云端资源已创建，请核对回收记录。"))}
                }
                if j.paused || model.snapshot.pending.contains(where:{$0.job==j.id}) || model.snapshot.warnings.contains(where:{$0.latest==j.id}) {
                    Button(L("Review request", "查看请求")){model.page = .approvals}.buttonStyle(.borderedProminent)
                }
            }
            Picker("",selection:$tab){
                Text(L("Overview", "概览")).tag(0)
                if j.host_request != true {Text(L("Commands \(j.steps)", "命令 \(j.steps)")).tag(1)}
                Text(L("Timeline", "时间线")).tag(2)
            }.pickerStyle(.segmented).labelsHidden()
            ScrollView {
                VStack(alignment:.leading,spacing:13){
                    if tab==0 {
                        overview
                    } else if let d=detail {
                        if tab==1 {
                            if d.live == true && j.live {
                                HStack(spacing:8) {
                                    ProgressView().controlSize(.small)
                                    Text(L("Live monitor · streaming commands as Host runs. Click Cancel job above to stop immediately.",
                                           "实时监控中 · 正在同步 Host 当前执行的命令；发现异常可随时点上方「取消任务」叫停。"))
                                        .font(.callout).foregroundStyle(.secondary)
                                }.panel(11)
                            }
                            if d.steps.isEmpty { Text(L("Waiting for the first command or final report. Recorded \(j.steps) step(s) so far.", "等待首条命令或最终报告。当前已记录 \(j.steps) 步。")).foregroundStyle(.secondary) }
                            ForEach(d.steps.indices,id:\.self){ i in
                                StepView(step:d.steps[i], index:i+1)
                            }
                        } else {
                            ForEach(d.events.indices,id:\.self){ i in
                                HStack(alignment:.firstTextBaseline,spacing:11){
                                    Text(clockText(d.events[i].stamp,full:true)).font(.caption.monospacedDigit()).foregroundStyle(.secondary)
                                    Circle().fill(Color.sea).frame(width:6,height:6)
                                    VStack(alignment:.leading,spacing:4) {
                                        let item=d.events[i]
                                        let round=item.generation.map { L("Attempt \($0) · ", "第 \($0) 轮 · ") } ?? ""
                                        Text(verbatim:round+item.title).font(.callout).textSelection(.enabled).help(item.code)
                                        if let note=d.events[i].note {
                                            Text(verbatim:note).font(.callout).textSelection(.enabled)
                                                .foregroundStyle(d.events[i].code=="HOST_PHASE_FAULT" ? Color.amber:Color.secondary)
                                        }
                                        if let tools=d.events[i].permitted_tools {
                                            Text(verbatim:L("Newly approved tools · ", "新许可的工具 · ")+tools.joined(separator:", "))
                                                .font(.caption).foregroundStyle(.secondary).textSelection(.enabled)
                                        }
                                    }
                                }.padding(.vertical,2)
                            }
                        }
                    } else { ProgressView() }
                }.frame(maxWidth:.infinity,alignment:.leading).padding(.trailing,8)
            }
        }.padding([.top,.leading],22).padding(.trailing,17).padding(.bottom,12).frame(maxWidth:.infinity,alignment:.leading)
    }
    @ViewBuilder var overview:some View {
        if let work=j.work {
            VStack(alignment:.leading,spacing:9) {
                HStack {
                    Label(L("Work item · ", "工作事项 · ")+String(work.id.prefix(8)),systemImage:"tray.full").font(.headline)
                    Text(L("\(work.turns) turn(s)", "\(work.turns) 次投递")).font(.callout).foregroundStyle(.secondary)
                    Spacer()
                    Badge(title:work.title,color:["budget","unknown","blocked","failed","changes_requested"].contains(work.status) ? .amber:.sea)
                }
                if work.goal != j.goal {
                    Text(verbatim:L("Original goal: ", "原始目标　")+work.goal).textSelection(.enabled).font(.callout)
                }
                if let epoch=work.epoch, work.claimed==true {
                    let transfers=max(0,epoch-(j.host_request==true ? 2 : 1))
                    Text(transfers>0
                         ? L("Claimed by DSH · \(transfers) handoff(s)", "DSH 会话已认领 · 已转交 \(transfers) 次")
                         : L("Claimed by DSH session", "DSH 会话已认领"))
                        .font(.callout).foregroundStyle(.secondary)
                }
                if j.host_request != true { HStack {
                    Text(L("Time used: ", "累计执行　")+work.budgetText).monospacedDigit()
                    Spacer()
                    if work.turns>1 {
                        Button(L("Same work item", "同一事项")){model.search=work.id}.buttonStyle(.link)
                    }
                    if work.latest != j.id && model.snapshot.jobs.contains(where:{$0.id==work.latest}){
                        Button(L("Latest turn", "最新投递")){model.search="";model.select(work.latest)}.buttonStyle(.link)
                    }
                }.font(.callout) }
                if work.status=="waiting_cell" {
                    Text(L("Handed back to DSH for technical follow-up; no manual relay needed.", "已交回 DSH 处理技术问题，无需人工转发。")).font(.callout).foregroundStyle(.secondary)
                } else if work.status=="unknown" {
                    Text(L("Execution outcome is unverified. Inspect existing evidence before retrying.", "实际执行结果仍需核查。请先核对已有证据，避免重复操作。")).font(.callout).foregroundStyle(Color.amber)
                }
            }.panel()
        }
        if let w=window {
            VStack(alignment:.leading,spacing:6) {
                HStack {
                    Label(L("Test window · ", "临时窗口 · ")+String(w.id.prefix(8)),systemImage:"clock").font(.headline)
                    Spacer()
                    Badge(title:w.expired && w.state=="ready" ? L("Expired, pending cleanup", "到期，待回收") : w.title,
                          color:w.state=="ready" && !w.expired ? .sea:.amber)
                }
                if let end=w.expires_at {
                    Text(L("Expires: ", "到期时间　")+clockText(end,full:true)).font(.callout)
                }
                if w.elevated==true && w.latest==j.id && !["failed","unknown"].contains(w.state) {
                    Label(L("Dedicated window scope active; reverts after close", "已启用窗口专用授权，关闭后恢复默认"),systemImage:"checkmark.shield").font(.callout)
                }
                Text(["failed","unknown"].contains(w.state)
                     ? (w.releaseRequest != nil
                        ? L("Cleanup is unverified and no task is running. DSH can verify cleanup on this window, or you can keep the failure record and release the local slot in Approvals.",
                            "回收未核实，且没有任务在运行。DSH 可关联原窗口继续核验回收；也可在「待处理」保留失败记录并解除本机占用。")
                        : (w.releaseBlockerText ?? L("Cleanup incomplete. DSH can request cleanup verification on this window.", "回收未完成。DSH 可关联原窗口再次发起核验与回收，必要时在「待处理」批准。")))
                     : L("Reply to DSH with feedback, extensions, or close requests. Expiry cleanup runs automatically when Mac is online.",
                         "请直接回复 DSH 反馈结果、申请延期或要求回收。到期由 Mac 尝试回收，离线会延迟。"))
                    .font(.callout).foregroundStyle(.secondary)
            }.panel()
        }
        VStack(alignment:.leading,spacing:10) {
            Label(j.host_request==true ? L("Host request to DSH", "Host 委托给 DSH") : L("DSH Delegation", "DSH 委托"),systemImage:"tray.and.arrow.down").font(.headline)
            Text(verbatim:j.goal).textSelection(.enabled).lineSpacing(3).lineLimit(expanded ? nil : 4)
            if expanded {ForEach(detail?.context ?? [],id:\.self){Text(verbatim:$0).textSelection(.enabled)}}
            if j.goal.count>90 || detail?.context.isEmpty==false {
                Button(expanded ? L("Collapse", "收起"):L("Show full text", "展开全文")){expanded.toggle()}.buttonStyle(.link)
            }
        }.panel()
        if j.host_request==true {
            VStack(alignment:.leading,spacing:9) {
                Label(L("DSH Reply", "DSH 回复"),systemImage:"arrowshape.turn.up.left").font(.headline)
                Text(verbatim:j.summary.isEmpty ? L("Waiting for DSH. Host does not modify the container directly.", "等待 DSH 处理。Host 不会直接操作容器。") : j.summary)
                    .textSelection(.enabled).font(.callout)
            }.panel()
        } else {
        VStack(alignment:.leading,spacing:11) {
            HStack {
                Label(L("Host Execution", "Host 执行"),systemImage:"terminal").font(.headline)
                Spacer()
                if j.steps>0 {Text(L("\(j.steps) steps · \(j.errors) non-zero", "\(j.steps) 步 · \(j.errors) 次非零退出")).foregroundStyle(j.errors>0 ? Color.amber:.secondary).font(.callout)}
            }
            if let usage=detail?.codex { UsageView(usage:usage) }
            if !j.revision.isEmpty { Text("Git   "+String(j.revision.prefix(12))).font(.callout.monospaced()).textSelection(.enabled) }
            if let grantID=detail?.grant_id {
                let matched=model.snapshot.grants.first{$0.target==j.target && $0.id==grantID}
                let elevated=detail?.window_elevated ?? (window?.grant==grantID && window?.latest==j.id ? window?.elevated:nil)
                let recovery=detail?.events.contains{$0.code=="WINDOW_RECOVERY_APPROVED"}==true
                let prodApproved=detail?.events.contains{$0.code=="PRODUCTION_CHANGE_APPROVED"}==true
                let prodUnapproved=matched?.isProduction==true && !prodApproved && detail?.events.contains{$0.code=="PRODUCTION_REVIEW_OFFERED"}==true
                let unapproved=prodUnapproved || (elevated != true && detail?.events.contains{$0.code=="WINDOW_REVIEW_OFFERED"}==true)
                let inactiveTitle=prodUnapproved
                    ? (j.code=="AWAITING_APPROVAL" ? L("Production approval pending", "生产授权待确认") : L("Production approval inactive", "生产授权未生效"))
                    : (j.code=="AWAITING_APPROVAL" ? L("Window approval pending", "窗口授权待确认") : L("Window approval inactive", "窗口授权未生效"))
                let title=matched == nil ? L("Superseded grant", "非当前授权") : unapproved ? inactiveTitle :
                    prodApproved ? L("Production grant", "生产变更授权") : recovery ? L("Cleanup-only grant", "仅核验与回收") : elevated==true ? L("Dedicated window grant", "窗口专用授权") : L("Default project grant", "项目默认授权")
                DisclosureGroup {
                    Text(verbatim:grantID).font(.caption.monospaced()).textSelection(.enabled)
                    if unapproved {
                        Text(prodUnapproved
                             ? L("No active production approval recorded for this delegation.", "本次生产委托尚无生效的变更授权记录。")
                             : L("No active window approval recorded for this request.", "本次申请尚无生效的窗口授权记录。")).font(.callout)
                    } else if let grant=matched {
                        if prodApproved {
                            Text(L("This production approval applies only to this single delegation and expires on completion.", "本次生产变更授权仅对该笔委托生效，结束后自动失效。")).font(.callout)
                        } else if recovery {
                            Text(L("Approved only for cleanup verification and teardown; window was not reopened.", "本次只批准以下范围中核验与回收的操作，未重新开放窗口。")).font(.callout)
                        }
                        Text(verbatim:grant.authority(elevated:elevated==true)).font(.callout).textSelection(.enabled)
                            .fixedSize(horizontal:false,vertical:true)
                        if elevated==true && !recovery {
                            Text(L("Scope applies only to this window and reverts to default after close.", "该范围仅适用于本次窗口，关窗后恢复项目默认授权。")).font(.callout).foregroundStyle(.secondary)
                        }
                    } else {
                        Text(L("This grant has been replaced or revoked; current project settings do not reflect it.", "本次使用的授权已更换或撤销。当前项目说明不能代表这次委托的范围。"))
                            .font(.callout).foregroundStyle(.secondary)
                    }
                } label: {
                    Text(verbatim:title+" · "+String(grantID.prefix(12)))
                        .font(.callout)
                }
            }
            if !j.summary.isEmpty {Text(verbatim:j.summary).textSelection(.enabled).lineSpacing(3)}
            Text(verbatim:j.code).font(.caption.monospaced()).foregroundStyle(.secondary)
            if let dep=detail?.deployment, !dep.isEmpty {
                Divider()
                Label(L("HTTPS & Cleanup Record", "HTTPS 与回收记录"),systemImage:"network").font(.headline)
                let remote=dep.contains("remote = true")
                HStack{
                    Badge(title:remote ? L("Remote preview", "云端预览"):L("Local staging", "本机测试"))
                    if dep.contains("tls_verified = true"){Badge(title:L("TLS verified", "TLS 验证通过"))}
                    if let line=dep.first(where:{$0.hasPrefix("status = ")}) {Badge(title:"HTTP "+String(line.dropFirst(9)))}
                }
                if dep.contains("ports_closed = true") {Label(L("Temporary ports closed", "临时端口已关闭"),systemImage:"checkmark.circle")}
                if remote {
                    Text(L("Withdrawal status checks the HTTPS endpoint only. Verify databases and other resources via tool cleanup evidence.", "撤回状态仅反映访问该 HTTPS 入口的结果。数据库等其他资源请核对工具的回收证据。"))
                        .font(.callout).foregroundStyle(.secondary)
                }
                DisclosureGroup(L("Raw observations", "查看原始观测")){Text(dep.joined(separator:"\n")).font(.callout.monospaced()).textSelection(.enabled)}
            }
        }.panel()
        if let a=detail?.attachment {
            VStack(alignment:.leading,spacing:9) {
                Label(a.partial ? L("Partial results · Incomplete", "部分结果 · 任务未完成") : L("Delivered Files", "回传文件"),systemImage:"paperclip").font(.headline)
                if a.verified {
                    ForEach(a.files.indices,id:\.self){i in
                        let file=a.files[i]
                        DisclosureGroup {
                            Text(verbatim:file.preview).font(.caption.monospaced()).textSelection(.enabled)
                        } label:{Text(verbatim:"\(file.name) · \(file.size) B")}
                    }
                    Text(L("Local copy verified. Preview shows up to 4000 chars per file; DSH confirms acceptance.", "本机副本校验通过。每个文件最多预览 4000 字符，收件由 DSH 确认。"))
                        .foregroundStyle(.secondary).font(.callout)
                } else {
                    Text(L("Delivered file missing or checksum mismatch; do not use.", "回传文件缺失或校验失败，请勿使用。")).foregroundStyle(Color.amber)
                }
                Text(verbatim:"SHA-256 · "+a.digest).font(.caption.monospaced()).textSelection(.enabled)
            }.panel()
        }
        if j.report {
            Label(L("Delivery records show what Host executed. Business acceptance is confirmed by the owning DSH session.", "交付记录说明 Host 做过什么。业务验收结论由负责本事项的 DSH 会话给出。"),systemImage:"info.circle")
                .font(.callout).foregroundStyle(.secondary).fixedSize(horizontal:false,vertical:true)
        }
        }
    }
}
struct StepView:View {
    let step:Step, index:Int
    var body:some View {
        DisclosureGroup {
            VStack(alignment:.leading,spacing:10){
                if let started=step.started_at {
                    HStack(spacing:12) {
                        Text(L("Started ", "开始时间 ")+clockText(started,full:true)).foregroundStyle(.secondary)
                        if let elapsed=step.elapsedText {
                            Text(L("Duration ", "耗时 ")+elapsed).foregroundStyle(.secondary)
                        }
                    }
                }
                Text(verbatim:step.program.isEmpty ? L("Command hidden", "命令正文未公开"):step.program)
                Divider()
                Text(verbatim:step.isRunning
                     ? L("Command is currently running…", "命令正在执行中…")
                     : step.output.isEmpty ? L("No public output", "无公开输出"):step.output)
                Text("SHA-256 · "+step.digest).foregroundStyle(.secondary)
            }.font(.caption.monospaced()).textSelection(.enabled).padding(.top,8)
        } label:{
            HStack(spacing:10) {
                Text("\(index). "+step.action).font(.headline).fixedSize()
                Text(verbatim:step.summary)
                    .font(.caption.monospaced())
                    .foregroundStyle(.secondary)
                    .lineLimit(1)
                    .truncationMode(.tail)
                    .frame(maxWidth:.infinity,alignment:.leading)
                if let elapsed=step.elapsedText, !step.isRunning {
                    Text(verbatim:elapsed).font(.caption.monospacedDigit()).foregroundStyle(.secondary).fixedSize()
                }
                if step.isRunning {
                    HStack(spacing:5) {
                        ProgressView().controlSize(.mini)
                        Badge(title:L("running", "执行中"),color:.blue)
                    }.fixedSize()
                } else if step.isDeclined {
                    Badge(title:L("declined", "已拒绝"),color:.amber)
                } else {
                    Badge(title:"exit \(step.exit)",color:step.exit==0 ? .sea:.amber)
                }
            }
        }.panel(13)
    }
}

struct HostPolicyView: View {
    @ObservedObject var model: Model
    var body: some View {
        ScrollView {
            VStack(alignment:.leading,spacing:16) {
                Header(name:L("Host Policy", "Host 全局权限边界"),
                       hint:L("Live read-only view of what Mac Host can access, what is hard-blocked, and every bound high-privilege CLI.",
                              "实时展示 Mac Host 当前可访问的目录、强制禁止的模型/工具，以及所有已授权的高权限 CLI 白名单。"))
                if let p = model.snapshot.host_policy {
                    VStack(alignment:.leading,spacing:10) {
                        HStack {
                            Label(L("Model & Runtime Guardrails", "模型与执行护栏"),systemImage:"cpu").font(.headline)
                            Spacer()
                            Badge(title:p.model_guard_active
                                  ? L("Strict model lock active", "严格模型锁定已启用")
                                  : L("Guard inactive", "未启用"), color:.sea)
                        }
                        policyRow(L("Host Codex CLI", "锁定 Codex CLI"), p.codex_binary)
                        policyRow(L("Execution model", "执行模型 / 强度"), "\(p.execution_model) · \(p.execution_effort)")
                        policyRow(L("AI summary model", "审批解读模型"), "\(p.explain_model) · \(p.explain_effort)")
                        policyRow(L("Network", "网络策略"),
                                  p.network_enabled
                                  ? L("Enabled for host-cli grants (project scope only)", "host-cli 目标允许联网（仅限授权范围）")
                                  : L("Offline", "离线"))
                        Text(L("Local model runtimes (Ollama, llama.cpp, MLX, local weights) and unbound outer model CLIs are hard-blocked at both OS sandbox and command gate layers.",
                               "本地模型引擎（Ollama、llama.cpp、MLX、本地权重）与未绑定的外层模型 CLI 均在系统沙箱和命令闸门两层强制阻断。"))
                            .font(.callout).foregroundStyle(.secondary)
                    }.panel()

                    VStack(alignment:.leading,spacing:10) {
                        Label(L("Filesystem Boundary", "目录访问边界"),systemImage:"folder.badge.gearshape").font(.headline)
                        pathGroup(L("Writable (scoped per run / project)", "可写目录（按任务与项目隔离）"), p.filesystem.writable, color:.sea)
                        Divider()
                        pathGroup(L("Read-only system roots", "只读系统目录"), p.filesystem.readonly_system, color:.secondary)
                        if !p.filesystem.readonly_grants.isEmpty {
                            Divider()
                            Text(L("Read-only project resource directories", "项目只读资源目录")).font(.callout.weight(.semibold))
                            ForEach(p.filesystem.readonly_grants) { g in
                                VStack(alignment:.leading,spacing:3) {
                                    Text(verbatim:"\(g.project) · \(g.target)").font(.caption.weight(.semibold)).foregroundStyle(.secondary)
                                    ForEach(g.paths, id:\.self) { path in
                                        Text(verbatim:path).font(.caption.monospaced()).textSelection(.enabled)
                                    }
                                }
                            }
                        }
                        Divider()
                        pathGroup(L("Hard denied (OS sandbox)", "硬拒绝目录（OS 沙箱 deny）"), p.filesystem.denied, color:.amber)
                    }.panel()

                    VStack(alignment:.leading,spacing:10) {
                        HStack {
                            Label(L("System Tool Allowlist & Hard Blocks", "系统工具白名单与全局禁令"),systemImage:"terminal").font(.headline)
                            Spacer()
                            if p.strict_allowlist_active == true {
                                Badge(title:L("Minimal POSIX allowlist", "最小白名单已生效"),color:.sea)
                            }
                        }
                        if let allow = p.ops_allowlist, !allow.isEmpty {
                            Text(L("Default minimal POSIX ops allowlist (\(allow.count) commands):", "默认最小 POSIX 运维白名单（共 \(allow.count) 条基础命令）："))
                                .font(.callout.weight(.semibold)).foregroundStyle(Color.sea)
                            Text(verbatim:allow.joined(separator:", "))
                                .font(.caption.monospaced()).textSelection(.enabled).foregroundStyle(.secondary)
                                .fixedSize(horizontal:false,vertical:true)
                            Divider()
                        }
                        Text(L("Shell PATH layout:", "Shell PATH 结构：")).font(.callout.weight(.semibold))
                        Text(verbatim:p.shell_path.joined(separator:"\n"))
                            .font(.caption.monospaced()).textSelection(.enabled).foregroundStyle(.secondary)
                        if let js = p.denied_js_runtimes, !js.isEmpty {
                            Divider()
                            Text(L("JS runtimes & package tools (disabled by default — bind explicitly per project via Add CLI):",
                                   "JS 运行时与包工具（默认禁用 — 如项目需要，请在「项目授权 → 添加 CLI」显式绑定）："))
                                .font(.callout.weight(.semibold)).foregroundStyle(Color.amber)
                            Text(verbatim:js.joined(separator:" · "))
                                .font(.caption.monospaced()).textSelection(.enabled)
                        }
                        if let compilers = p.denied_compilers, !compilers.isEmpty {
                            Divider()
                            Text(L("Compilers & build tools (globally disabled):", "编译器与构建工具链（默认全局禁用）："))
                                .font(.callout.weight(.semibold)).foregroundStyle(Color.amber)
                            ForEach(compilers, id:\.self) { item in
                                HStack(spacing:6) {
                                    Image(systemName:"xmark.shield.fill").foregroundStyle(Color.amber).font(.caption)
                                    Text(verbatim:item).font(.caption.monospaced())
                                }
                            }
                        }
                        if let pkgs = p.denied_package_managers, !pkgs.isEmpty {
                            Divider()
                            Text(L("System package managers (globally disabled):", "系统包管理器（默认全局禁用）："))
                                .font(.callout.weight(.semibold)).foregroundStyle(Color.amber)
                            Text(verbatim:pkgs.joined(separator:" · "))
                                .font(.caption.monospaced()).textSelection(.enabled)
                        }
                        Divider()
                        Text(L("Hard-blocked local model runtimes & unbound model CLIs:", "强制阻断的本地模型运行时与未绑定模型 CLI：")).font(.callout.weight(.semibold))
                        ForEach(p.denied_patterns, id:\.self) { pat in
                            HStack(spacing:6) {
                                Image(systemName:"xmark.shield.fill").foregroundStyle(Color.amber).font(.caption)
                                Text(verbatim:pat).font(.caption.monospaced())
                            }
                        }
                        let installedBlocked = p.denied_model_runtimes.filter(\.present)
                        if !installedBlocked.isEmpty {
                            Divider()
                            Text(L("Detected on this Mac and actively sandbox-denied:", "已检测到安装在本机且正处于沙箱硬拒绝的路径："))
                                .font(.caption.weight(.semibold)).foregroundStyle(Color.amber)
                            ForEach(installedBlocked) { item in
                                Text(verbatim:item.path).font(.caption.monospaced()).textSelection(.enabled)
                            }
                        }
                    }.panel()

                    VStack(alignment:.leading,spacing:10) {
                        HStack {
                            Label(L("Authorized High-Privilege CLI Whitelist", "已授权高权限 CLI 白名单"),systemImage:"checkmark.seal").font(.headline)
                            Spacer()
                            Badge(title:"\(p.bound_clis.count)",color:.sea)
                        }
                        if p.bound_clis.isEmpty {
                            Text(L("No bound CLIs registered across any project.", "当前没有任何项目绑定高权限 CLI。"))
                                .font(.callout).foregroundStyle(.secondary)
                        } else {
                            ForEach(p.bound_clis) { cli in
                                Divider()
                                HStack(alignment:.top) {
                                    VStack(alignment:.leading,spacing:3) {
                                        HStack(spacing:8) {
                                            Text(verbatim:cli.alias).font(.callout.weight(.semibold))
                                            Text(verbatim:"\(cli.project) · \(cli.target)").font(.caption).foregroundStyle(.secondary)
                                            if !cli.variable.isEmpty {
                                                Text(verbatim:cli.variable).font(.caption.monospaced()).foregroundStyle(.secondary)
                                            }
                                        }
                                        Text(verbatim:cli.executable).font(.caption.monospaced()).foregroundStyle(.secondary).textSelection(.enabled)
                                    }
                                    Spacer()
                                    VStack(alignment:.trailing,spacing:4) {
                                        Badge(title:sourceName(cli.source),color:.blue)
                                        Text(cli.production
                                             ? L("Per-run prod approval", "生产逐次审批")
                                             : cli.trusted ? L("Allowed for project", "项目已允许")
                                             : cli.window_tool ? L("Allowed in window", "窗口内允许")
                                             : L("Approval required", "按次审批"))
                                            .font(.caption).foregroundStyle(.secondary)
                                    }
                                }
                            }
                        }
                    }.panel()
                } else {
                    Blank(icon:"shield.lefthalf.filled",
                          title:L("Policy unavailable", "暂无法读取 Host 权限摘要"),
                          hint:L("Wait for the Mac Host snapshot to finish loading.", "等待 Mac Host 状态刷新完成。"))
                }
            }.padding(26)
        }
    }

    private func policyRow(_ label:String, _ value:String) -> some View {
        HStack(alignment:.firstTextBaseline,spacing:10) {
            Text(verbatim:label).font(.caption.weight(.semibold)).foregroundStyle(.secondary).frame(width:130,alignment:.leading)
            Text(verbatim:value).font(.caption.monospaced()).textSelection(.enabled)
        }
    }

    private func pathGroup(_ title:String, _ paths:[String], color:Color) -> some View {
        VStack(alignment:.leading,spacing:4) {
            Text(verbatim:title).font(.callout.weight(.semibold)).foregroundStyle(color)
            ForEach(paths, id:\.self) { path in
                Text(verbatim:path).font(.caption.monospaced()).textSelection(.enabled)
            }
        }
    }
}
struct Preferences:View {
    @ObservedObject var model:Model
    @AppStorage("defaultVault") private var vault=""
    @State private var reference=""
    @State private var expected=""
    @State private var verified=false
    @State private var confirm=false
    @State private var login=SMAppService.mainApp.status
    var body:some View {
        ScrollView{
        VStack(alignment:.leading,spacing:18){
            Header(name:L("Settings", "设置"),hint:L("Menu bar app and CLI share the same local Mac Host service.", "菜单栏与命令行使用同一个 Mac 后台。"))
            HStack {
                VStack(alignment:.leading,spacing:4) {
                    Label(L("Interface Language", "界面语言"),systemImage:"globe").font(.headline)
                    Text(L("Applies to the menu bar app and AI approval summaries.", "同时控制菜单栏界面与待处理 AI 审批解读的语言。"))
                        .font(.caption).foregroundStyle(.secondary)
                }
                Spacer()
                Picker("",selection:$model.language) {
                    ForEach(AppLanguage.allCases) { lang in
                        Text(lang.displayName).tag(lang)
                    }
                }.pickerStyle(.segmented).labelsHidden().frame(width:190)
            }.panel()
            if let data=model.snapshot.codex {
                ExplainSettingsCard(model:model,data:data).panel()
                CodexButton(model:model,data:data,grant:nil).panel()
            }
            if (model.snapshot.cleanup ?? 0)>0 {
                HStack{
                    Text(L("Pending Keychain items to remove · \(model.snapshot.cleanup ?? 0)", "待删除的钥匙串条目 · \(model.snapshot.cleanup ?? 0)"))
                    Spacer()
                    Button(L("Retry cleanup", "重试清理")){model.invoke(["action":"cleanup_keys"])}.disabled(model.busy)
                }.panel()
            }
            HStack {
                Label(L("Job & approval notifications", "任务与审批通知"),systemImage:"bell")
                Spacer()
                if model.notifications {Badge(title:L("Allowed", "系统已允许"))}
                else {Button(L("Enable notifications", "开启通知")){model.enableAlerts()}}
            }.panel()
            HStack{
                Label(L("Open menu bar app at login", "登录 Mac 时打开菜单栏 App"),systemImage:"power")
                Spacer()
                if login == .requiresApproval {
                    Button(L("Open Login Items", "查看登录项")){SMAppService.openSystemSettingsLoginItems()}
                } else {
                    Toggle("",isOn:Binding(get:{login == .enabled},set:{ enabled in
                        do {
                            if enabled {try SMAppService.mainApp.register()}
                            else {try SMAppService.mainApp.unregister()}
                        } catch {model.problem=L("macOS did not update Login Items. You can still launch the app directly.", "系统未更改登录项。可从固定目录直接打开 App。")}
                        login=SMAppService.mainApp.status
                    })).labelsHidden().toggleStyle(.switch).tint(.sea)
                }
            }.panel()
            VStack(alignment:.leading,spacing:12){
                Label("1Password",systemImage:"key.horizontal").font(.headline)
                TextField(L("Default vault (prefills op:// when adding CLIs)", "默认保险库，用于添加 CLI 时预填引用"),text:$vault).onChange(of:vault){_,_ in
                    reference=vault.isEmpty ? "":"op://"+vault+"/"
                }
                Text(L("Specified fields are read only when you click Verify or approve a tool call. Vaults are never listed.", "只有你点击验证或批准了工具使用时才会读取指定字段。不会列举保险库。")).font(.callout).foregroundStyle(.secondary)
                TextField(L("op://Vault/Item/Field", "op://保险库/项目/字段"),text:$reference).onChange(of:reference){_,_ in verified=false}
                HStack{
                    SecureField(L("Optional: non-sensitive test text to match", "可选，输入非敏感测试文字做比对"),text:$expected).onChange(of:expected){_,_ in verified=false}
                    Button(L("Verify field…", "验证指定字段…")){confirm=true}.disabled(model.busy || !reference.hasPrefix("op://") || reference.hasSuffix("/"))
                }
                if verified {Label(L("Field verified; value was not displayed or saved.", "字段验证通过，未显示或保存内容。"),systemImage:"checkmark.circle.fill").foregroundStyle(Color.sea)}
            }.textFieldStyle(.roundedBorder).panel()
            VStack(alignment:.leading,spacing:9) {
                Text(L("Environment", "运行环境")).font(.headline)
                Text("Agent Mail  "+(Bundle.main.object(forInfoDictionaryKey:"CFBundleShortVersionString") as? String ?? "—")+"  ·  Host  "+model.snapshot.version)
                Text("agent-mail · Rust · "+Bridge.signature).font(.callout)
                Text(Bridge.executable.path).textSelection(.enabled).font(.caption.monospaced())
                if Bundle.main.object(forInfoDictionaryKey:"AgentMailSignature") as? String != "certificate" {
                    Text(L("After rebuilding, macOS may re-prompt for permissions. Verify app name and path.", "重新构建后，macOS 可能再次确认系统权限。请核对程序名称和路径。")).font(.callout).foregroundStyle(.secondary)
                }
                Text(Bridge.root.path).textSelection(.enabled).font(.callout.monospaced())
                Text(L("Closing this window leaves the menu bar app running. Quitting the app does not stop the background Host.", "关闭窗口后仍可从菜单栏打开。退出 App 不会停止收件服务。"))
                if !model.snapshot.integrated {Text(L("This Host supports viewing history but is not integrated for interactive approvals.", "当前 Host 支持查看历史记录，暂未接入交互审批。")).foregroundStyle(Color.amber)}
            }.panel()
            Button(L("Quit Agent Mail", "退出 Agent Mail")){NSApp.terminate(nil)}
        }.padding(26)
        }.onAppear{if !vault.isEmpty && reference.isEmpty {reference="op://"+vault+"/"}}
        .onReceive(NotificationCenter.default.publisher(for:NSApplication.didBecomeActiveNotification)){_ in
            login=SMAppService.mainApp.status
        }
        .alert(L("Read this 1Password field once via op?", "允许通过 op 读取下列字段一次？"),isPresented:$confirm){
            Button(L("Cancel", "取消"),role:.cancel){}
            Button(L("Read & Verify", "读取并验证")){
                var args:[String:Any]=["action":"check_op","confirm":true,"reference":reference]
                if !expected.isEmpty {args["expected"]=expected}
                let ref=reference
                verified=false;expected=""
                model.invoke(args){if ref==reference {verified=true}}
            }
        } message:{Text(verbatim:reference)}
    }
}
