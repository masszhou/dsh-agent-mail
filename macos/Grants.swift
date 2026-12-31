import SwiftUI
import AppKit

func sourceName(_ source:String)->String {
    switch source {
    case "op":return "1Password"
    case "keychain":return L("macOS Keychain", "Mac 钥匙串")
    case "login":return L("Local login", "本机登录")
    default:return L("Paste once", "每次粘贴")
    }
}
func modeName(_ mode:String)->String {
    switch mode {
    case "ask":return L("Manual review", "手动审阅")
    case "auto":return L("Codex auto-review", "Codex 自动审阅")
    default:return L("Legacy", "原有后台")
    }
}
struct GrantList:View {
    @ObservedObject var model:Model
    @State private var add=false
    var body:some View {
        ScrollView{
            LazyVStack(alignment:.leading,spacing:14){
                HStack{
                    Header(name:L("Grants", "项目授权"),
                           hint:L("Configure Host scope and bound CLI tools. Changes require fresh approval for that target.", "在这里设置 Host 的工作范围和可用工具。更改后，该目标需要重新授权。"))
                    if model.snapshot.integrated {
                        Button{add=true}label:{Label(L("Add Project", "添加项目"),systemImage:"plus")}
                        .buttonStyle(.borderedProminent).controlSize(.large).tint(.sea)
                    }
                }
                if !model.snapshot.integrated {Caution(text:L("Update Host to a version that supports interactive approvals.", "请先将 Host 更新到支持交互审批的版本。"))}
                ForEach(Array(model.snapshot.grantIssues.enumerated()),id:\.offset){_,issue in
                    Caution(text:issue.description)
                        .textSelection(.enabled)
                }
                ForEach(model.snapshot.grants){g in
                    GrantCard(model:model,g:g)
                }
                if model.snapshot.grants.isEmpty && model.snapshot.grantIssues.isEmpty {
                    Text(L("Add a Git repository and scope so DSH can discover this project.", "添加 Git 来源和测试范围后，DSH 就能发现该项目。")).foregroundStyle(.secondary)
                }
            }.padding(24)
        }.sheet(isPresented:$add){ProjectForm(model:model)}
    }
}
enum Editor:String,Identifiable { case configure,attach,create
    var id:String {rawValue}
}
struct WindowDraft {
    var enabled=false
    var minutes="60"
    var limit="120"
    var valid:Bool {
        guard enabled else {return true}
        guard let n=Int(minutes),let m=Int(limit) else {return false}
        return (1...1440).contains(n) && (n...1440).contains(m)
    }
    var payload:Any {
        guard enabled,let n=Int(minutes),let m=Int(limit) else {return NSNull()}
        return ["minutes":n,"max_minutes":m]
    }
}
struct WindowEditor:View {
    @Binding var draft:WindowDraft
    var body:some View {
        Toggle(L("Allow DSH to request time-limited retained environments", "允许 DSH 申请限时保留环境"),isOn:$draft.enabled)
        if draft.enabled {
            HStack {
                Text(L("Retain for", "就绪后保留"))
                TextField("60",text:$draft.minutes).frame(width:60)
                Text(L("min, max with extensions", "分钟，含延期最多"))
                TextField("120",text:$draft.limit).frame(width:60)
                Text(L("min", "分钟"))
            }
            Text(draft.valid
                 ? L("Mac initiates cleanup on expiry. Sleep, offline, or missing permits may delay cleanup.", "到期由 Mac 发起回收。离线、休眠或缺少许可可能导致延迟。")
                 : L("Enter integers between 1 and 1440; max cannot be lower than initial duration.", "请输入 1 至 1440 之间的整数。上限不得低于初始时长。"))
                .font(.callout).foregroundStyle(draft.valid ? Color.secondary:Color.amber)
        }
    }
}
struct WindowAuthorityDraft {
    var brief=""
    var only=Set<String>()
    var tools:Set<String>?
    var bundled:Set<String> {tools ?? only}
    var hasBrief:Bool {!brief.trimmingCharacters(in:.whitespacesAndNewlines).isEmpty}
    func writeChanges(to req:inout [String:Any],for g:Grant) {
        if brief != (g.window_brief ?? "") {req["window_brief"]=brief}
        if only != Set(g.window_only ?? []) {req["window_only"]=only.sorted()}
        let preset=hasBrief ? tools:nil
        if preset != g.window_tools.map({Set($0)}) {
            if let preset {req["window_tools"]=preset.sorted()}
            else {req["window_tools"]=NSNull()}
        }
    }
    func problem(for g:Grant,enabled:Bool)->String? {
        if !enabled || !hasBrief {
            if !(g.window_only ?? []).isEmpty {
                return L("Clear window-only tool restrictions or detach those tools before clearing dedicated window scope.", "先单独保存工具限制的变更或解除对应工具绑定，才能清空专用授权或关闭窗口。")
            }
            if !only.isEmpty {return L("Uncheck window-only tool restrictions first.", "请先取消已勾选的工具限制。")}
            if !enabled && !brief.isEmpty {return L("Enable time-limited environments or clear the dedicated window brief.", "请开启限时保留环境，或先清空窗口专用授权。")}
        }
        if !brief.isEmpty && !hasBrief {return L("Enter a window brief or leave it blank.", "请填写专用授权范围或清空此栏。")}
        if brief.utf8.count>2048 {return L("Dedicated window brief exceeds 2048 bytes.", "窗口专用授权超过 2048 字节。")}
        let missing=g.cleanupTools.subtracting(bundled)
        if hasBrief && !missing.isEmpty {
            return L("Cleanup requires bundling these tools: ", "回收需要一并批准以下工具，请改用自定义组合或勾选仅限窗口。")+missing.sorted().joined(separator:", ")
        }
        return nil
    }
}
struct WindowAuthorityEditor:View {
    let g:Grant
    let enabled:Bool
    @Binding var draft:WindowAuthorityDraft
    private var canRestrict:Bool {enabled && draft.hasBrief && draft.brief.utf8.count<=2048}
    var body:some View {
        VStack(alignment:.leading,spacing:9) {
            HStack {
                Text(L("Dedicated Window Scope · Optional", "窗口专用授权 · 可选")).font(.headline)
                Spacer()
                Text(L("\(draft.brief.utf8.count) / 2048 bytes", "\(draft.brief.utf8.count) / 2048 字节")).font(.caption).foregroundStyle(.secondary)
            }
            Text(L("Confirmed together with tools on each window opening; reverts to default scope after close.", "每次开窗时一起确认操作范围和工具，关窗后恢复项目默认授权。"))
                .font(.callout).foregroundStyle(.secondary)
            TextField(L("Describe resources, actions, and limits for this window. Never include secrets.", "写明本窗口允许的资源、操作和限制。请勿填写密钥。"),text:$draft.brief,axis:.vertical)
                .lineLimit(2...5)
            if !g.bindings.isEmpty && (draft.hasBrief || !draft.only.isEmpty || !(g.window_only ?? []).isEmpty) {
                toolPreset
                let released=Set(g.window_only ?? []).subtracting(draft.only)
                if !released.isEmpty {
                    Caution(text:L("Removing restrictions allows these tools under default project scope: ", "取消限制后，以下工具在项目默认范围内也可申请调用。")+released.sorted().joined(separator:", "))
                }
            }
            if let message=draft.problem(for:g,enabled:enabled) {
                Text(verbatim:message).font(.callout).foregroundStyle(Color.amber)
            } else if !draft.hasBrief && !g.cleanupTools.isEmpty {
                Caution(text:L("Clearing the dedicated window scope also clears its cleanup verification rules.", "清空窗口专用授权会同时解除该窗口的回收核验要求。"))
            }
        }
    }
    private var toolPreset:some View {
        VStack(alignment:.leading,spacing:9) {
            Picker(L("Bundle on open", "开窗时一并批准"),selection:Binding(get:{draft.tools != nil},set:{custom in
                draft.tools=custom ? draft.only.union(g.cleanupTools):nil
            })) {
                Text(L("Match window-only tools", "跟随仅限窗口的工具")).tag(false)
                Text(L("Custom", "自定义")).tag(true)
            }.pickerStyle(.segmented).disabled(!canRestrict)
            Grid(alignment:.leading,horizontalSpacing:17,verticalSpacing:6) {
                GridRow {
                    Button(L("All window-only", "全部限于窗口")){draft.only=Set(g.bindings.map(\.alias))}
                        .disabled(!canRestrict).buttonStyle(.link)
                    Text(L("Window-only", "仅限窗口"))
                    Text(L("Bundle", "一并批准"))
                }
                ForEach(g.bindings){b in
                    GridRow {
                        VStack(alignment:.leading,spacing:2) {
                            Text(verbatim:b.alias)
                            if let label=g.cleanupLabel(b.alias) {
                                Text(verbatim:label).font(.caption).foregroundStyle(.secondary)
                            }
                        }.frame(maxWidth:.infinity,alignment:.leading)
                        Toggle(b.alias+" window-only",isOn:Binding(get:{draft.only.contains(b.alias)},set:{yes in
                            if yes {draft.only.insert(b.alias)} else {draft.only.remove(b.alias)}
                        })).disabled(!canRestrict && !draft.only.contains(b.alias))
                        Toggle(b.alias+" bundle",isOn:Binding(get:{draft.bundled.contains(b.alias)},set:{yes in
                            if yes {draft.tools?.insert(b.alias)} else {draft.tools?.remove(b.alias)}
                        })).disabled(!canRestrict || draft.tools==nil || g.cleanupTools.contains(b.alias))
                    }.toggleStyle(.checkbox).labelsHidden()
                }
            }
            Text(L("Window-only tools cannot run under default scope. Bundled tools can run repeatedly within the approved window.", "仅限窗口的工具在项目默认范围内不可用。一并批准的工具可在本窗口内重复调用，其余工具沿用已有许可或按需询问。"))
                .font(.callout).foregroundStyle(.secondary)
        }
    }
}
struct GrantCard:View {
    @ObservedObject var model:Model
    let g:Grant
    @State private var editor:Editor?
    @State private var remove=""
    @State private var retiring=false
    var interactive:Bool {g.review != "legacy"}
    var elevated:Bool {
        model.snapshot.windows.contains{$0.matches(g) && $0.elevated==true && !["failed","unknown"].contains($0.state)}
    }
    func change(_ action:String,_ data:[String:Any]=[:]){
        model.invoke(["action":action,"target":g.target,"grant":g.id].merging(data){a,_ in a})
    }
    func chooseReplacement(_ tool:ToolBinding) {
        let panel=NSOpenPanel()
        panel.canChooseDirectories=false
        panel.treatsFilePackagesAsDirectories=true
        panel.prompt=L("Stage for Review", "放入待处理")
        panel.message=L("Select a trusted Mac executable (app bundles can be browsed). Replacement applies only after review.", "选择可信的 Mac 程序（可展开 .app 内部目录）。核对并确认后才会更换。")
        if panel.runModal() == .OK,let url=panel.url {
            model.invoke(["action":"stage_tool","target":g.target,"grant":g.id,
                          "alias":tool.alias,"executable":url.path]){model.page = .approvals}
        }
    }
    var body:some View {
        VStack(alignment:.leading,spacing:11){
            HStack{
                Text(verbatim:g.target).font(.system(size:16,weight:.semibold)).textSelection(.enabled)
                Text(verbatim:g.project).foregroundStyle(.secondary)
                Spacer()
                if g.isProduction {Badge(title:L("Production · Per-run", "生产 · 逐次审批"),color:.amber)}
                else if g.remember {Badge(title:L("Auto-accept", "自动接收"),color:.blue)}
                else if g.window_task==true {Badge(title:L("Auto-accept in window", "窗口内自动接收"),color:.blue)}
                Badge(title:g.runtime=="host-cli" ? modeName(g.review):g.runtime,color:interactive ? .sea:.secondary)
            }
            HStack{
                Label(g.environment,systemImage:"globe")
                Text("·  "+(g.scope=="deliver" ? L("Deliver files", "可交付文件"):L("Report only", "只回传报告")))
                if let ref=g.ref {Text("·  "+ref)}
                if g.mcp==true {Text("·  MCP")}
            }.font(.callout).foregroundStyle(.secondary)
            if g.inactive_reason != nil {
                Caution(text:L("Grant preserved, but legacy preview tools require migration. Host will not advertise or run this target until updated.", "已保留原授权。旧版预览工具尚未迁移，当前 Host 不会执行此目标或向 DSH 声明可用。请核对替代工具后再启用。"))
            }
            if let w=g.window {
                Label(L("Retain \(w.minutes) min (max \(w.max_minutes) min with extensions)", "可申请保留 \(w.minutes) 分钟，含延期最多 \(w.max_minutes) 分钟"),systemImage:"clock").font(.callout)
            }
            if !g.domain.isEmpty {Text(verbatim:"*."+g.domain).font(.callout.monospaced()).textSelection(.enabled)}
            if let repo=g.repository,!repo.isEmpty {
                Text(verbatim:repo+(g.tracking=="origin" ? " · origin":"")).font(.caption.monospaced()).foregroundStyle(.secondary).textSelection(.enabled)
            }
            if g.hasWindowBrief {
                Text(L("Default project scope", "项目默认授权")).font(.headline)
            }
            Text(verbatim:g.brief).font(.callout).textSelection(.enabled).fixedSize(horizontal:false,vertical:true)
            if let brief=g.window_brief,g.hasWindowBrief {
                DisclosureGroup {
                    Text(verbatim:brief).font(.callout).textSelection(.enabled).fixedSize(horizontal:false,vertical:true)
                    Text(g.windowTools.isEmpty
                         ? L("No pre-approved tools on open", "开窗时不预先批准工具")
                         : L("Bundled on open: ", "开窗时一并批准　")+g.windowTools.joined(separator:", "))
                        .font(.callout).textSelection(.enabled)
                } label: {
                    Text(elevated
                         ? L("Dedicated window scope · active until close", "窗口专用授权 · 本窗口已启用，关闭后恢复默认")
                         : L("Dedicated window scope · reviewed per opening", "窗口专用授权 · 开窗时单独确认"))
                        .font(.callout.weight(.medium))
                }
            }
            if interactive {
                if g.candidate_issue==true {
                    Caution(text:L("Staged candidate record is corrupted and cannot be approved. Existing grant remains active.", "本机候选程序记录损坏，不能批准更换。原授权仍然有效，请核对本机记录。"))
                }
                ForEach(g.bindings){b in
                    Divider()
                    HStack{
                        Image(systemName:"terminal").foregroundStyle(Color.sea)
                        VStack(alignment:.leading,spacing:4){
                            HStack{Text(verbatim:b.alias).bold();Text(sourceName(b.source));Text(verbatim:b.variable)}
                            Text(verbatim:b.executable).font(.caption.monospaced()).textSelection(.enabled)
                            if b.source=="op" {Text(verbatim:b.itemPath).font(.caption).textSelection(.enabled)}
                            if let label=g.cleanupLabel(b.alias) {
                                Text(verbatim:label).font(.caption).foregroundStyle(.secondary)
                            }
                        }
                        Spacer()
                        if g.windowOnly(b.alias) && !elevated {
                            Badge(title:L("Window scope only", "仅限窗口专用授权"),color:.secondary)
                        } else if g.isProduction {
                            Badge(title:L("Per production run", "随生产委托逐次确认"),color:.amber)
                        } else {
                            Badge(title:b.permission,color:b.trusted==true || b.window_tool==true ? .sea:.secondary)
                        }
                        if !g.managed && model.snapshot.integrated {
                            if g.candidate?.alias==b.alias {
                                Button(L("Review change", "审阅更换")){model.page = .approvals}
                            } else if g.candidate==nil {
                                Button(L("Replace…", "更换程序…")){chooseReplacement(b)}
                                    .disabled(model.busy || !model.health.isEmpty || g.candidate_issue==true)
                            }
                        }
                        Button(L("Remove", "移除")){remove=b.alias}
                            .disabled(g.cleanupTools.contains(b.alias))
                    }
                }
            }
            if let data=model.snapshot.codex { CodexButton(model:model,data:data,grant:g) }
            if g.runtime=="host-cli" && model.snapshot.integrated {
                Divider()
                HStack{
                    Button(interactive ? L("Review settings", "审阅设置"):L("Enable approvals", "接入审批")){editor = .configure}
                    if interactive {
                        Button(L("Add CLI", "添加 CLI")){editor = .attach}
                        if !g.isProduction && g.hasPermits {Button(L("Revoke permits", "撤销记住的许可")){change("forget")}}
                    }
                    Spacer()
                    Button(L("New cloud target", "新建云端目标")){editor = .create}
                    if interactive && g.bindings.isEmpty {
                        Button(L("Remove target", "移除目标"),role:.destructive){retiring=true}
                    }
                }.disabled(model.busy)
            }
        }.panel(18)
        .sheet(item:$editor){e in GrantEditor(model:model,g:g,kind:e)}
        .alert(L("Remove CLI binding?", "移除 CLI 授权？"),isPresented:Binding(get:{!remove.isEmpty},set:{if !$0{remove=""}})){
            Button(L("Cancel", "取消"),role:.cancel){}
            Button(L("Remove", "移除"),role:.destructive){change("detach",["alias":remove])}
        } message:{Text(L("Deletes any Keychain item saved by this app for this tool, while keeping your local logins and 1Password entries intact.", "此操作会一并删除本 App 为该工具保存的钥匙串条目，保留原始登录与 1Password 项。"))}
        .alert(L("Remove target \(g.target)?", "移除目标 "+g.target+"？"),isPresented:$retiring){
            Button(L("Cancel", "取消"),role:.cancel){}
            Button(L("Remove", "移除"),role:.destructive){change("retire")}
        } message:{Text(L("DSH will no longer be able to delegate to this target. Source code and history remain intact.", "DSH 将不能再委托此目标。项目源码和历史记录会保留。"))}
    }
}

struct GrantEditor:View {
    @Environment(\.dismiss) var dismiss
    @ObservedObject var model:Model
    let g:Grant
    let kind:Editor
    @State private var mode="ask"
    @State private var mcp=false
    @State private var alias=""
    @State private var binary=""
    @State private var source="op"
    @State private var variable=""
    @State private var reference=""
    @State private var token=""
    @State private var name=""
    @State private var domain=""
    @State private var brief=""
    @State private var window=WindowDraft()
    @State private var authority=WindowAuthorityDraft()
    @State private var agreed=false
    @AppStorage("defaultVault") private var vault=""
    var title:String {kind == .attach ? L("Add CLI", "添加 CLI") : kind == .create ? L("New Cloud Target", "新建云端目标"):L("Review Settings", "审阅设置")}
    var canConfigureWindow:Bool {kind == .configure && g.remote==true && !g.managed}
    var valid:Bool {
        if kind == .attach {
            return !alias.isEmpty && binary.hasPrefix("/") && (source=="login" || !variable.isEmpty)
            && (source != "op" || reference.hasPrefix("op://")) && (source != "keychain" || !token.isEmpty)
        }
        if kind == .create {return !domain.isEmpty && !name.isEmpty && !brief.isEmpty && window.valid}
        if canConfigureWindow {
            if mode=="legacy" && g.hasWindowBrief {return false}
            if authority.problem(for:g,enabled:mode != "legacy" && window.enabled) != nil {return false}
        }
        return mode=="legacy" || (!brief.isEmpty && brief.utf8.count<=(g.isProduction ? 2048:1024) && window.valid)
    }
    func save(){
        var req:[String:Any]=["action":kind.rawValue,"target":g.target,"grant":g.id]
        if kind == .attach {
            req["binding"]=["alias":alias,"executable":binary,"source":source,
                            "variable":source=="login" ? "":variable,"reference":source=="op" ? reference:""]
            req["confirm"]=agreed
            if source=="keychain" {req["token"]=token}
            token=""
        } else {
            req["review"]=mode
            req["confirm"]=agreed
            req["brief"]=brief
            if mode != "legacy" && (kind == .create || (g.remote==true && !g.managed)) {req["window"]=window.payload}
            if mode != "legacy" && canConfigureWindow {
                authority.writeChanges(to:&req,for:g)
            }
            if kind == .create {req["name"]=name;req["domain"]=domain}
            else {req["mcp"]=mcp}
        }
        model.invoke(req){dismiss()}
    }
    var body:some View {
        VStack(alignment:.leading,spacing:15) {
            Header(name:title,hint:g.target+"  ·  "+g.project+"  ·  "+(g.ref ?? ""))
            Divider()
            if kind == .attach {bindingPanel}
            else {
                ScrollView {
                    editorBody.frame(maxWidth:.infinity,alignment:.leading).padding(3)
                }.frame(maxHeight:434)
            }
            Toggle(kind == .attach
                   ? L("I understand the actual permissions available to this tool", "我了解工具实际可用的权限")
                   : L("I have verified the target and authorized scope", "我已核对目标和授权范围"),isOn:$agreed)
            if !model.problem.isEmpty {Text(verbatim:model.problem).foregroundStyle(Color.amber)}
            HStack {
                Spacer()
                Button(L("Cancel", "取消")){model.problem="";dismiss()}.keyboardShortcut(.cancelAction)
                Button(L("Save", "保存")){save()}.buttonStyle(.borderedProminent).tint(.sea)
                    .disabled(!valid || !agreed || model.busy)
            }.controlSize(.large).disabled(model.busy)
        }.textFieldStyle(.roundedBorder).padding(25).frame(width:580)
        .onAppear{
            if kind == .configure {
                mode=g.review=="legacy" ? "ask":g.review
                mcp=g.mcp ?? false
                brief=g.brief
                authority=WindowAuthorityDraft(brief:g.window_brief ?? "",only:Set(g.window_only ?? []),
                                               tools:g.window_tools.map{Set($0)})
                if let w=g.window {window=WindowDraft(enabled:true,minutes:String(w.minutes),limit:String(w.max_minutes))}
            }
            if !vault.isEmpty {reference="op://"+vault+"/"}
        }
    }
    var editorBody:some View {
        VStack(alignment:.leading,spacing:13) {
                if kind == .create {
                    TextField(L("New target name, e.g. web-staging", "新目标名，例如 web-staging"),text:$name)
                    TextField(L("Preview domain (without https:// or *.)", "独立测试域名，不含 https:// 或 *."),text:$domain)
                    Text(L("Reuses this project's Git source and scope with a dedicated temporary HTTPS domain. Add CLIs after saving.", "沿用此项目的 Git 来源和交付范围，使用独立的临时 HTTPS 地址。由 Codex 自行选用工具，无静态驱动。保存后可添加 CLI。")).font(.callout)
                }
                Picker(L("Extra permissions", "额外权限"),selection:$mode){
                    Text("Ask me").tag("ask")
                    Text("Approve for me").tag("auto")
                    if kind == .configure && !g.isProduction && g.bindings.isEmpty && g.review != "legacy" {Text(L("Legacy", "原有后台")).tag("legacy")}
                }.pickerStyle(.segmented)
                if mode != "legacy" {
                    if canConfigureWindow {Text(L("Default project scope", "项目默认授权")).font(.headline)}
                    else if g.isProduction {Text(L("Production scope brief (max 2048 bytes)", "生产授权说明（最多 2048 字节）")).font(.headline)}
                    TextField(g.isProduction
                              ? L("Describe allowed production projects, databases, workers, backup/rollback rules, and prohibitions. Never include secrets.", "写明允许操作的生产项目、数据库、Worker、备份与回滚要求及禁止项。勿填密钥。")
                              : L("Describe allowed test accounts, projects, and resource boundaries. Never include secrets.", "授权说明，写明可用的测试账号、项目和资源边界。勿填密钥。"),text:$brief,axis:.vertical).lineLimit(2...5)
                    if kind == .create || (g.remote==true && !g.managed) {
                        WindowEditor(draft:$window)
                        if canConfigureWindow && (window.enabled || !authority.brief.isEmpty || g.hasWindowBrief || !authority.only.isEmpty) {
                            WindowAuthorityEditor(g:g,enabled:window.enabled,draft:$authority)
                        }
                    }
                    Text(g.isProduction
                         ? L("Production targets never remember long-term permits. Every run requires an exact Git SHA and a single confirmation in the menu bar.", "生产目标不提供长期自动许可。每次委托须指定精确 Git 提交，并在菜单栏确认一次后自主执行整轮变更与回滚。")
                         : mode=="auto" ? L("Codex auto-review decides extra permissions. New tasks and bound CLIs still prompt unless remembered.", "由 Codex 的自动审阅器决定额外权限。新任务和已绑定的 CLI 仍会单独请求许可，除非你选择记住。")
                         : L("First task and extra permissions are reviewed by you. Workspace commands and network access are available by default.", "首个任务与额外权限交给你决定。工作目录内的命令与联网默认可用。可按任务或项目允许 CLI。"))
                    if kind == .configure {
                        Toggle(L("Enable local Codex MCP servers", "启用本机 Codex 已配置的 MCP 服务"),isOn:$mcp)
                        if g.managed {Caution(text:L("This target keeps the managed static driver. Create a new cloud target for dynamic apps.", "此目标保留静态驱动。部署动态应用请新建云端目标。"))}
                    }
                    Caution(text:L("Runs in an isolated local Codex session. Does not inherit Desktop approvals. Actual privileges depend on the CLI, account, and MCP configuration.", "使用本机 Codex 的独立会话和配置。不会继承 Desktop 会话的批准。项目说明约束操作意图，实际权限取决于 CLI、账号和 MCP 的设置。"))
                } else {
                    Text(L("Reverts this target to non-interactive legacy mode.", "此目标将恢复到原来的非交互后台。"))
                    if canConfigureWindow && (g.hasWindowBrief || !authority.brief.isEmpty) {
                        Text(L("Clear and save the dedicated window brief first.", "请先在审阅设置中清空窗口专用授权并保存。")).foregroundStyle(Color.amber)
                    }
                }
        }
    }
    @ViewBuilder var bindingPanel:some View {
        TextField(L("Command alias, e.g. wrangler", "命令别名，例如 wrangler"),text:$alias)
        HStack{
            TextField(L("Absolute path to trusted CLI", "可信 CLI 的绝对路径"),text:$binary)
            Button(L("Find in PATH", "从 PATH 查找")){
                struct Located:Decodable{let path:String}
                let name=alias
                Bridge.send(["action":"locate","name":name]){(r:Result<Located,Error>) in
                    if name==alias {
                        switch r {
                        case .success(let value):binary=value.path;model.problem=""
                        case .failure(let e):model.problem=e.localizedDescription
                        }
                    }
                }
            }.disabled(alias.isEmpty)
            Button(L("Browse…", "选择…")){
                let panel=NSOpenPanel()
                panel.canChooseDirectories=false
                panel.treatsFilePackagesAsDirectories=true
                if panel.runModal() == .OK,let url=panel.url {
                    binary=url.path
                    if alias.isEmpty {alias=url.deletingPathExtension().lastPathComponent.lowercased()}
                }
            }
        }
        Picker(L("Credential source", "登录来源"),selection:$source){
            ForEach(["op","once","keychain","login"],id:\.self){s in Text(sourceName(s)).tag(s)}
        }.pickerStyle(.segmented)
        if source != "login" {
            TextField(L("Environment variable name (UPPERCASE, digits, underscores)", "该 CLI 接收令牌的环境变量名（大写字母、数字和下划线）"),text:$variable)
            if source=="op" {TextField(L("op://Vault/Item/Field", "op://保险库/项目/字段"),text:$reference)}
            if source=="keychain" {SecureField(L("Paste token to store in macOS Keychain", "粘贴令牌并存入本机钥匙串"),text:$token)}
            Text(source=="op"
                 ? L("Stores only the field reference; reads only when an approved call runs.", "只保存字段引用。获准调用后才读取，撤销记住的许可不影响绑定。")
                 : source=="keychain"
                    ? L("Stored in macOS Keychain and deleted when this binding is removed.", "使用 Mac 钥匙串。移除绑定时一并删除此 App 保存的条目。")
                    : L("Pasted in Approvals for a single invocation and never stored.", "在待处理中粘贴，单次调用后不保存。"))
        } else {
            Text(L("Uses your Mac home directory and existing CLI login; shell env vars are not auto-imported.", "运行此 CLI 时使用 Mac 用户目录和现有登录。不会自动导入终端的环境变量。"))
        }
        Caution(text:L("Actual CLI privileges are determined by its account; configs, plugins, and child processes may inherit them. Bind only trusted tools and projects.", "CLI 的真实权限由账号决定，配置、扩展和子进程也可能继承权限。长期许可还可能被工作区内的项目代码使用。仅绑定可信工具和项目。"))
    }
}

struct ProjectForm:View {
    @Environment(\.dismiss) var dismiss
    @ObservedObject var model:Model
    @State private var project=""
    @State private var target=""
    @State private var repo=""
    @State private var branch="main"
    @State private var tracking=false
    @State private var brief=""
    @State private var level="build"
    @State private var window=WindowDraft()
    @State private var domain=""
    @State private var review="ask"
    @State private var share=false
    @State private var confirm=false
    var valid:Bool {
        !project.isEmpty && !target.isEmpty && !repo.isEmpty && !branch.isEmpty && !brief.isEmpty &&
        brief.utf8.count <= (level=="production" ? 2048 : 1024) &&
        (level != "remote" || (!domain.isEmpty && window.valid)) && confirm
    }
    func save(){
        var args:[String:Any]=["action":"register","confirm":true,"name":target,"project":project,
            "ref":"refs/heads/"+branch,"repository":repo,"tracking":tracking && repo.hasPrefix("/"),
            "brief":brief,"level":level,"domain":domain,"review":review,"share":share,"scope":share ? "deliver":"inspect"]
        if level=="remote" {args["window"]=window.payload}
        model.invoke(args){dismiss()}
    }
    var body:some View {
        VStack(alignment:.leading,spacing:13){
            Header(name:L("Add Git Project", "添加 Git 项目"),hint:L("Register a trusted source and scope. DSH chooses tasks per delegation.", "只登记可信来源和长期权限。DSH 每次委托时自行决定任务。"))
            HStack{
                TextField(L("Project name, e.g. sample", "项目名，例如 sample"),text:$project)
                TextField(L("Target name, e.g. sample-mac", "DSH 目标名，例如 sample-mac"),text:$target)
            }
            Text(L("Lowercase letters, digits, and hyphens; starts with a letter; max 48 chars.", "名称使用小写字母、数字和短横线，以字母开头，最多 48 字符。")).font(.caption).foregroundStyle(.secondary)
            HStack{
                TextField(L("Local Git path or GitHub SSH / HTTPS URL", "本机 Git 仓库绝对路径或 GitHub SSH / HTTPS 地址"),text:$repo)
                Button(L("Browse…", "选择…")){
                    let panel=NSOpenPanel()
                    panel.canChooseDirectories=true
                    panel.canChooseFiles=false
                    if panel.runModal() == .OK,let url=panel.url {
                        repo=url.resolvingSymlinksInPath().path
                        if project.isEmpty {project=url.lastPathComponent.lowercased().replacingOccurrences(of:"_",with:"-")}
                        if target.isEmpty {target=project+"-mac"}
                    }
                }
            }
            HStack{
                Text(L("Branch", "分支"))
                TextField(L("Branch name", "分支名"),text:$branch)
                if repo.hasPrefix("/") {Toggle(L("Track local origin branch", "读取本地 origin 跟踪分支"),isOn:$tracking)}
            }
            Text(L("For private repos use a local Git path or Host-authorized SSH. GitHub URLs must end with .git.", "私有仓库请选本机 Git 或 Host 已授权的 SSH。GitHub 地址须以 .git 结尾。")).font(.caption).foregroundStyle(.secondary)
            Divider()
            Picker(L("Scope level", "授权范围"),selection:$level){
                Text(L("Build & Check", "检查与构建")).tag("build")
                Text(L("Local HTTPS", "本机 HTTPS")).tag("local")
                Text(L("Remote HTTPS", "云端 HTTPS")).tag("remote")
                Text(L("Production", "生产运维")).tag("production")
            }.pickerStyle(.segmented)
            if level=="remote" {
                TextField(L("Non-production preview domain (no https:// or *.)", "非生产预览域名，不含 https:// 或 *."),text:$domain)
                WindowEditor(draft:$window)
            }
            if level=="production" {
                Caution(text:L("Production targets disable auto-approval. Every run requires a full 40-char Git SHA and explicit menu bar confirmation. Backups stay privately on this Mac.", "生产目标禁用长期自动允许，每次委托必须指定完整 40 位 Git 提交并在菜单栏逐次确认。备份保存在本机私有目录，不回传 Cell。"))
            }
            TextField(level=="production"
                      ? L("Allowed production resources, backup/migration/deploy/rollback scope, and prohibitions (no secrets)", "允许操作的生产资源、备份/迁移/部署/回滚边界与禁止项（不要填写任何密钥）")
                      : L("Allowed test resources, purpose, and boundaries (no secrets)", "允许操作的测试资源、用途和边界（不要填写任何密钥）"),text:$brief,axis:.vertical).lineLimit(3...5)
            Picker(L("Codex extra permissions", "Codex 额外权限"),selection:$review){
                Text("Ask me").tag("ask")
                Text("Approve for me").tag("auto")
            }.pickerStyle(.segmented)
            Toggle(L("Allow sharing read-only text artifacts with Cell", "允许把文本制品副本交给整个 Cell"),isOn:$share)
            Caution(text:L("Host accesses the network and runs this repo's code. File manifests, summaries, and filtered reports return to DSH. This brief does not narrow cloud account permissions.", "Host 会联网并执行该项目代码。文件清单、摘要和经筛选的命令报告会返回 DSH。此处的项目说明不会缩小云账号本身的权限。"))
            Toggle(level=="production"
                   ? L("I verified the source and production boundaries and understand every production run requires confirmation", "已核对来源与生产边界，知悉每次生产变更均须在菜单栏单独确认")
                   : L("I verified the source and scope for non-production use", "已检查来源与访问范围，仅授权非生产用途"),isOn:$confirm)
            if !model.problem.isEmpty {Text(verbatim:model.problem).foregroundStyle(Color.amber)}
            HStack{
                Spacer()
                Button(L("Cancel", "取消")){model.problem="";dismiss()}.keyboardShortcut(.cancelAction)
                Button(L("Add Project", "添加项目")){save()}.buttonStyle(.borderedProminent).tint(.sea).disabled(!valid)
            }.disabled(model.busy).controlSize(.large)
        }.padding(24).textFieldStyle(.roundedBorder).frame(width:590)
    }
}
