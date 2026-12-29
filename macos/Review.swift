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
            Blank(icon:"checkmark.shield",title:"暂无待处理请求",hint:"新的委托、命令授权、登录和产品决策会出现在这里。")
        } else {
            ScrollView {
                LazyVStack(alignment:.leading,spacing:17){
                    Header(name:"待处理",hint:"所有决定只在 Mac 上生效。请核对目标、来源与操作范围。")
                    ForEach(s.warnings){w in
                        VStack(alignment:.leading,spacing:10) {
                            Label(w.target+" · "+(w.expired && !s.online ? "已到期，Host 离线" : w.title),systemImage:"exclamationmark.triangle")
                                .font(.headline).foregroundStyle(Color.amber)
                            Text("临时资源可能仍在运行。请确认后台在线，让 DSH 查询这笔委托并核对或重试回收。")
                            Text(verbatim:w.latest).font(.caption.monospaced()).textSelection(.enabled)
                            if s.jobs.contains(where:{$0.id==w.latest}) {
                                Button("查看任务"){model.search="";model.select(w.latest);model.page = .jobs}.buttonStyle(.link)
                            }
                        }.panel()
                    }
                    ForEach(s.pending){r in
                        ReviewCard(model:model,r:r).id(r.nonce)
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

private struct WindowAuthority:View {
    let g:Grant
    var elevated=false
    var body:some View {
        VStack(alignment:.leading,spacing:6) {
            HStack(alignment:.firstTextBaseline) {
                Text(elevated ? "本窗口授权" : "项目默认授权").font(.headline)
                // Keep one selectable ID while emphasizing its short form.
                (Text(verbatim:String(g.id.prefix(12))).bold()
                 + Text(verbatim:String(g.id.dropFirst(12))).foregroundColor(.secondary))
                    .font(.caption.monospaced()).textSelection(.enabled)
                    .help("选中可复制完整授权编号")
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
    var names:[String] {(includeTask ? ["后续委托与回收"]:[]) + tools}
    var sourceLabel:String {
        let rev=String((w.revision ?? "").prefix(12))
        return [g.project,rev,g.repository ?? ""].joined(separator:" · ")
    }
    var explanation:String {
        let head=g.target+" · "+String(w.id.prefix(8))
        return head+"\n"+names.joined(separator:"、")+"\n工具将使用所绑定账号的实际权限。可在项目授权撤销。"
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
            .alert("仅在这个窗口允许所选项？",isPresented:$confirm) {
                Button("取消",role:.cancel){}
                Button("确认允许"){approveSelection()}
            } message: {Text(verbatim:explanation)}
    }
    var panelContent:some View {
        VStack(alignment:.leading,spacing:10) {
            HStack {
                Label("本窗口许可",systemImage:"clock").font(.headline)
                Badge(title:g.target)
                Text(String(w.id.prefix(8))).font(.caption.monospaced())
                Spacer()
                Text(w.title).foregroundStyle(.secondary)
            }
            Text(verbatim:sourceLabel).textSelection(.enabled)
            WindowAuthority(g:g,elevated:elevated)
            if g.hasWindowBrief {
                Text(elevated ? "本窗口关闭后恢复项目默认授权。" : "本次开窗未启用专用授权。补选工具不能扩大操作范围。")
                    .font(.callout).foregroundStyle(.secondary)
            }
            if accepted {
                Label("后续委托与回收已允许",systemImage:"checkmark.circle.fill").foregroundStyle(Color.sea)
            } else {
                Toggle("允许本窗口后续委托与回收",isOn:$task)
                Text("包括继续处理、限额内延期和到期回收。未选时，每笔新委托都需确认。")
                    .font(.callout).foregroundStyle(.secondary)
            }
            permissionRows
            controlRow
        }
    }
    var permissionRows:some View {
            ForEach(g.bindings){b in
                if g.windowOnly(b.alias) && !elevated {
                    Text(b.alias+" · 未启用窗口专用授权").foregroundStyle(.secondary)
                } else if b.trusted==true || b.window_tool==true {
                    Label(b.alias+" · "+b.permission,systemImage:"checkmark.circle.fill").foregroundStyle(Color.sea)
                } else if available.contains(where:{$0.alias==b.alias}) {
                    Toggle(isOn:Binding(get:{selected.contains(b.alias)},set:{yes in
                        if yes {selected.insert(b.alias)} else {selected.remove(b.alias)}
                    })) {
                        Text(verbatim:b.alias+" · "+b.credentialLabel)
                    }.help(b.executable)
                } else {Text(b.alias+" · 请在上方请求中单独审阅").foregroundStyle(.secondary)}
            }
    }
    @ViewBuilder var controlRow:some View {
            Text("允许工具只免去本窗口内的逐次询问。工具可以接受不同参数，Host 仍须遵守上面的操作范围。")
                .font(.callout).foregroundStyle(.secondary)
            if !accepted || !available.isEmpty {
                Button("允许所选项…"){confirm=true}.buttonStyle(.borderedProminent).tint(.sea)
                    .disabled(names.isEmpty || model.busy || !model.health.isEmpty || !model.snapshot.online || w.expired)
            }
    }
}

struct OpeningSelection {
    private(set) var activated=false
    private(set) var tools=Set<String>()

    mutating func activate(_ yes:Bool,for g:Grant) {
        activated = yes && g.hasWindowBrief
        if !activated {tools.subtract(g.window_only ?? [])}
    }
    mutating func select(_ alias:String,_ yes:Bool,for g:Grant) {
        if yes && (activated || !g.windowOnly(alias)) {tools.insert(alias)}
        else {tools.remove(alias)}
    }
}

struct OpeningReview:View {
    let g:Grant
    let scope:Request.Scope
    let accept:([String],Bool)->Void
    @Environment(\.dismiss) private var dismiss
    @State private var selection=OpeningSelection()
    var buttonTitle:String {
        let count=selection.tools.count
        if g.hasWindowBrief {
            let title=selection.activated ? "按专用授权开窗" : "按默认授权开窗"
            return count==0 ? title : title+"并允许 \(count) 个工具"
        }
        return count==0 ? "仅允许窗口委托与回收" : "允许窗口及 \(count) 个工具"
    }
    var body:some View {
        VStack(alignment:.leading,spacing:11) {
            Text("允许本窗口委托与回收").font(.title2.bold())
            Text(verbatim:g.project+" · "+g.target+" · "+String(scope.id.prefix(8)))
            Text("含本次委托、后续排查、延期及到期回收。就绪后 \(scope.minutes) 分钟，含延期最多 \(scope.max_minutes) 分钟。")
            if g.hasWindowBrief {
                Toggle("仅本次启用窗口专用授权",isOn:Binding(get:{selection.activated},set:{selection.activate($0,for:g)}))
                    .font(.headline).toggleStyle(.checkbox)
                Text("勾选后，专用范围取代项目默认范围。关窗后恢复默认，下次开窗需重新勾选。")
                    .font(.callout).foregroundStyle(.secondary)
            }
            Divider()
            ScrollView {
                VStack(alignment:.leading,spacing:10) {
                    if let brief=g.window_brief,g.hasWindowBrief {
                        HStack {
                            Text("窗口专用授权").font(.headline)
                            Badge(title:selection.activated ? "本次启用":"未启用",color:selection.activated ? .sea:.secondary)
                        }
                        Text(verbatim:brief).font(.callout).textSelection(.enabled)
                            .fixedSize(horizontal:false,vertical:true)
                    }
                    WindowAuthority(g:g)
                    Divider()
                    Text("一并允许的工具").font(.headline)
                    Text("未勾选的可用工具在首次调用时单独询问。所选工具可用不同参数调用，并使用绑定账号的实际权限。")
                        .font(.callout).foregroundStyle(.secondary)
                    if g.bindings.isEmpty {Text("此目标未绑定工具。")}
                    ForEach(g.bindings){b in
                        let locked=g.windowOnly(b.alias) && !selection.activated
                        if b.trusted==true && !locked {
                            Label(b.alias+" · 项目已允许",systemImage:"checkmark.circle.fill").foregroundStyle(Color.sea)
                        } else {
                            Toggle(isOn:Binding(get:{selection.tools.contains(b.alias)},set:{yes in
                                selection.select(b.alias,yes,for:g)
                            })) {
                                VStack(alignment:.leading,spacing:3) {
                                    Text(verbatim:b.alias+" · "+b.credentialLabel+(g.windowOnly(b.alias) ? " · 仅限专用授权" : ""))
                                    Text(verbatim:b.executable).font(.caption.monospaced()).foregroundStyle(.secondary)
                                }
                            }.toggleStyle(.checkbox).disabled(locked)
                        }
                    }
                }.frame(maxWidth:.infinity,alignment:.leading)
            }.frame(maxHeight:300)
            Divider()
            Text("请核对上方的授权说明和工具列表。允许工具只免去本窗口内的逐次询问，Host 仍须遵守所选授权范围。窗口关闭后本次许可失效。").font(.callout)
            HStack {
                Button("取消"){dismiss()}.keyboardShortcut(.cancelAction)
                Spacer()
                Button(buttonTitle){
                    accept(selection.tools.sorted(),selection.activated)
                }.buttonStyle(.borderedProminent).tint(.sea)
            }
        }.padding(24).frame(width:570)
    }
}

struct ReviewCard:View {
    @ObservedObject var model:Model
    let r:Request
    @State private var token=""
    @State private var selectTools=false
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
        if r.kind=="credential" && choice=="once" {return "已处理，继续"}
        if r.window != nil && (isTool || r.kind=="task") {
            switch choice {
            case "once":return "仅本次调用"
            case "task":return "仅本任务"
            case "window":return "本窗口内允许…"
            case "project":return "项目长期允许…"
            default:break
            }
        }
        switch choice {
        case "once": return r.kind=="permissions" ? "允许本轮" : r.kind=="token" ? "仅使用一次" : "允许一次"
        case "task": return isTool ? "任务内允许此工具":"允许此任务"
        case "project":return isTool ? "项目内允许此工具…":"自动接受此项目…"
        case "session":return "允许本次会话…"
        default:return "拒绝"
        }
    }
    func decide(_ choice:String,tools:[String]=[],activateWindow:Bool=false) {
        var request=r.answer(choice,tools:tools,activateWindow:activateWindow)
        if r.kind=="token" && choice != "deny" {request["token"]=token}
        token=""
        model.invoke(request)
    }
    var body:some View {
        VStack(alignment:.leading,spacing:13){
            HStack{
                Badge(title:r.target)
                Text(verbatim:r.title).font(.system(size:17,weight:.semibold))
                Spacer()
                Label(clockText(r.expires,full:true)+" 到期",systemImage:"clock").font(.callout).foregroundStyle(.secondary)
            }
            if r.kind=="credential" {
                if let b=g?.bindings.first(where:{$0.alias==r.alias && $0.source=="op"}) {
                    Label("1Password · 保险库 › 条目 › 字段",systemImage:"key.horizontal").font(.callout).foregroundStyle(.secondary)
                    Text(verbatim:b.itemPath).font(.headline).textSelection(.enabled)
                    Text("只在 1Password 中修改。不要把密码或令牌发给 DSH。").font(.callout)
                }
            } else if let grant=g {
                HStack{
                    Text(verbatim:grant.project).fontWeight(.semibold)
                    Text(verbatim:grant.environment)
                    Text(grant.review=="auto" ? "Codex 自动审阅" : "手动审阅")
                    Text(grant.mcp==true ? "MCP 已开启":"MCP 已关闭")
                    Text(grant.share=="cell" ? "可回传文件":"仅回传报告")
                    Spacer()
                    Button("查看任务"){model.search="";model.select(r.job);model.page = .jobs}.buttonStyle(.link)
                }
                if let repo=grant.repository,!repo.isEmpty {
                    Text(verbatim:repo+(grant.tracking=="origin" ? " · origin":"")).font(.caption.monospaced()).textSelection(.enabled)
                }
                if grant.hasWindowBrief {
                    WindowAuthority(g:grant,elevated:elevated)
                    if r.opening {
                        Text("如需本窗口专用授权，请点「本窗口内允许…」并勾选启用。直接允许任务只使用项目默认范围。")
                            .font(.callout).foregroundStyle(Color.sea)
                    }
                } else {
                    Text(verbatim:grant.brief).font(.callout).foregroundStyle(.secondary).textSelection(.enabled)
                }
                if !grant.domain.isEmpty {Text(verbatim:"*."+grant.domain).font(.callout.monospaced())}
                if !grant.bindings.isEmpty {
                    Text("工具许可 · "+grant.bindings.map{b in
                        b.alias+"（"+(grant.windowOnly(b.alias) && !elevated ? "仅限专用授权" : b.permission)+"）"
                    }.joined(separator:"、"))
                        .font(.callout)
                }
            }
            if let w=r.window {
                HStack {
                    Label(w.title+"临时窗口 · "+String(w.id.prefix(8)),systemImage:"clock")
                    if w.action=="close" {Text("仅核对和回收")}
                    else if let end=w.expires_at {Text(clockText(end)+" 到期")}
                    else {Text("就绪后 \(w.minutes) 分钟，含延期最多 \(w.max_minutes) 分钟")}
                }.font(.callout).foregroundStyle(.secondary)
                if w.action=="open" && r.kind=="task" {
                    Caution(text:"到期由 Mac 发起回收。离线、休眠或缺少许可都会延迟回收，无法保证云端准时删除。任务和工具的窗口许可需分别选择。")
                }
            }
            Divider()
            Text(r.kind=="task" ? "DSH 的请求 · 请独立审阅" : r.kind=="credential" ? "恢复操作":"本次请求的原文").font(.headline)
            Text(verbatim:r.body).font(.system(size:13,design:r.kind=="task" ? .default:.monospaced))
                .lineSpacing(3).lineLimit(r.kind=="task" && !expanded ? 7:nil)
                .textSelection(.enabled).fixedSize(horizontal:false,vertical:true)
            if r.kind=="task" && (r.body.count>140 || r.body.filter{$0=="\n"}.count>=6) {
                Button(expanded ? "收起":"展开委托全文（\(r.body.count) 字符）"){expanded.toggle()}.buttonStyle(.link)
            }
            if r.kind=="token" {
                SecureField("粘贴令牌，仅传给本次调用",text:$token).controlSize(.large)
            }
            if isTool {
                Caution(text:"工具可能加载项目配置、扩展和子进程。它们能使用该账号的实际权限。记住许可后，工作区内运行的代码也能用其他参数调用此工具。")
            } else if r.kind=="task" {
                Caution(text:"允许后，Codex 可以在任务目录运行代码并联网。额外权限按审阅模式处理。CLI 登录由你另行授权。")
            } else if r.kind=="permissions" {
                Caution(text:"目录或网络权限适用于这轮 Codex 执行中的多条命令。")
            }
            HStack{
                Button("拒绝",role:.destructive){decide("deny")}
                Spacer()
                if r.opening && g?.hasWindowBrief==true && r.choices.contains("window") {
                    Button("仅本任务 · 默认授权"){decide("task")}
                    Button("本窗口内允许…"){selectTools=true}
                        .buttonStyle(.borderedProminent).tint(.sea)
                } else {
                    ForEach(r.choices.filter{$0 != "deny" && $0 != r.choices[1] && !(r.kind=="permissions" && $0=="session")},id:\.self){c in
                        Button(caption(c)){
                            if c=="window" && r.opening {
                                selectTools=true
                            } else if ["session","project","window"].contains(c) {
                                extended=c
                            } else {decide(c)}
                        }
                    }
                    Button(caption(r.choices[1])){decide(r.choices[1])}
                        .buttonStyle(.borderedProminent).tint(.sea)
                        .disabled(g==nil || (r.kind=="token" && token.isEmpty))
                }
            }.controlSize(.large).disabled(model.busy || !model.health.isEmpty || !model.snapshot.online)
        }.panel(20)
        .sheet(isPresented:$selectTools) {
            if let grant=g, let scope=r.window {
                OpeningReview(g:grant,scope:scope){tools,activate in
                    selectTools=false
                    decide("window",tools:tools,activateWindow:activate)
                }
            }
        }
        .alert(extended=="session" ? "扩大到此 Codex 会话？":extended=="window" ? "为本次窗口记住许可？":"为此目标记住许可？",
               isPresented:Binding(get:{!extended.isEmpty},set:{if !$0 {extended=""}}),presenting:extended){scope in
            Button("取消",role:.cancel){}
            Button("确认允许"){decide(scope)}
        } message:{ _ in
            if extended=="window" {
                Text((isTool ? "本窗口后续委托也能用其他参数调用此工具。" : "本窗口后续委托将自动接收，工具许可另行决定。")
                     + "包括限额内延期和到期后的回收。关闭后失效，可在项目授权撤销。")
            } else {
                Text(extended=="session" ? "本次任务的 Codex 会话可以复用该权限。":isTool ?
                     "此目标以后的任务也能调用该工具，可更改参数并使用其实际账号权限。可从项目授权撤销。":
                     "此目标下未来的委托，包括新提交的源码，将直接执行。工具仍按各自的授权处理。在项目授权中可以取消。")
            }
        }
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
struct PausedCard:View {
    @ObservedObject var model:Model
    let j:Job
    @State private var choice=""
    var roadmap:Bool {j.code=="ROADMAP_REQUIRED"}
    var delegated:Bool {model.snapshot.grants.contains(where:{$0.target==j.target})}
    var body:some View {
        VStack(alignment:.leading,spacing:13){
            HStack {
                Badge(title:j.target)
                Text(roadmap ? "产品决策":"需要完成登录").font(.headline)
                Spacer()
                Button("查看任务"){model.search="";model.select(j.id);model.page = .jobs}.buttonStyle(.link)
            }
            Text(verbatim:j.goal).textSelection(.enabled)
            if !j.summary.isEmpty {Text(verbatim:j.summary).textSelection(.enabled)}
            if roadmap && delegated {TextField("产品选择（请勿输入令牌或密码）",text:$choice)}
            else if roadmap {Text("请先在项目中完成决策，再确认继续。")}
            else {Text("请先在对应工具中完成登录，确认后 Host 会恢复任务。").foregroundStyle(.secondary)}
            Button(roadmap ? "提交决策并继续":"已登录，继续"){
                model.invoke(["action":"resolve","id":j.id,"seq":j.seq,"choice":choice])
            }.controlSize(.large).buttonStyle(.borderedProminent).tint(.sea)
                .disabled(model.busy || (roadmap && delegated && choice.trimmingCharacters(in:.whitespacesAndNewlines).isEmpty))
        }.panel()
    }
}
