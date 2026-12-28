import SwiftUI
import AppKit

func sourceName(_ source:String)->String {
    switch source {
    case "op":return "1Password"
    case "keychain":return "Mac 钥匙串"
    case "login":return "本机登录"
    default:return "每次粘贴"
    }
}
func modeName(_ mode:String)->String {
    switch mode {
    case "ask":return "手动审阅"
    case "auto":return "Codex 自动审阅"
    default:return "原有后台"
    }
}
struct GrantList:View {
    @ObservedObject var model:Model
    @State private var add=false
    var body:some View {
        ScrollView{
            LazyVStack(alignment:.leading,spacing:14){
                HStack{
                    Header(name:"项目授权",hint:"在这里设置 Host 的工作范围和可用工具。更改后，该目标需要重新授权。")
                    if model.snapshot.integrated {
                        Button{add=true}label:{Label("添加项目",systemImage:"plus")}
                        .buttonStyle(.borderedProminent).controlSize(.large).tint(.sea)
                    }
                }
                if !model.snapshot.integrated {Caution(text:"请先将 Host 更新到支持交互审批的版本。")}
                ForEach(model.snapshot.grants){g in
                    GrantCard(model:model,g:g)
                }
                if model.snapshot.grants.isEmpty {
                    Text("添加 Git 来源和测试范围后，DSH 就能发现该项目。").foregroundStyle(.secondary)
                }
            }.padding(24)
        }.sheet(isPresented:$add){ProjectForm(model:model)}
    }
}
enum Editor:String,Identifiable { case configure,attach,create
    var id:String {rawValue}
}
struct GrantCard:View {
    @ObservedObject var model:Model
    let g:Grant
    @State private var editor:Editor?
    @State private var remove=""
    @State private var retiring=false
    var interactive:Bool {g.review != "legacy"}
    func change(_ action:String,_ data:[String:Any]=[:]){
        model.invoke(["action":action,"target":g.target,"grant":g.id].merging(data){a,_ in a})
    }
    var body:some View {
        VStack(alignment:.leading,spacing:11){
            HStack{
                Text(verbatim:g.target).font(.system(size:16,weight:.semibold)).textSelection(.enabled)
                Text(verbatim:g.project).foregroundStyle(.secondary)
                Spacer()
                if g.remember {Badge(title:"自动接收",color:.blue)}
                Badge(title:g.runtime=="host-cli" ? modeName(g.review):g.runtime,color:interactive ? .sea:.secondary)
            }
            HStack{
                Label(g.environment,systemImage:"globe")
                Text("·  "+(g.scope=="deliver" ? "可交付文件":"只回传报告"))
                if let ref=g.ref {Text("·  "+ref)}
                if g.mcp==true {Text("·  MCP")}
            }.font(.callout).foregroundStyle(.secondary)
            if !g.domain.isEmpty {Text(verbatim:"*."+g.domain).font(.callout.monospaced()).textSelection(.enabled)}
            if let repo=g.repository,!repo.isEmpty {
                Text(verbatim:repo+(g.tracking=="origin" ? " · origin":"")).font(.caption.monospaced()).foregroundStyle(.secondary).textSelection(.enabled)
            }
            Text(verbatim:g.brief).font(.callout).textSelection(.enabled).fixedSize(horizontal:false,vertical:true)
            if interactive {
                ForEach(g.bindings){b in
                    Divider()
                    HStack{
                        Image(systemName:"terminal").foregroundStyle(Color.sea)
                        VStack(alignment:.leading,spacing:4){
                            HStack{Text(verbatim:b.alias).bold();Text(sourceName(b.source));Text(verbatim:b.variable)}
                            Text(verbatim:b.executable).font(.caption.monospaced()).textSelection(.enabled)
                            if b.source=="op" {Text(verbatim:b.reference).font(.caption).textSelection(.enabled)}
                        }
                        Spacer()
                        Badge(title:b.trusted==true ? "项目已允许":"需授权",color:b.trusted==true ? .sea:.secondary)
                        Button("移除"){remove=b.alias}
                    }
                }
            }
            if let data=model.snapshot.codex { CodexButton(model:model,data:data,grant:g) }
            if g.runtime=="host-cli" && model.snapshot.integrated {
                Divider()
                HStack{
                    Button(interactive ? "审阅设置":"接入审批"){editor = .configure}
                    if interactive {
                        Button("添加 CLI"){editor = .attach}
                        if g.remember || g.bindings.contains(where:{$0.trusted==true}) {Button("撤销记住的许可"){change("forget")}}
                    }
                    Spacer()
                    Button("新建云端目标"){editor = .create}
                    if interactive && g.bindings.isEmpty {
                        Button("移除目标",role:.destructive){retiring=true}
                    }
                }.disabled(model.busy)
            }
        }.panel(18)
        .sheet(item:$editor){e in GrantEditor(model:model,g:g,kind:e)}
        .alert("移除 CLI 授权？",isPresented:Binding(get:{!remove.isEmpty},set:{if !$0{remove=""}})){
            Button("取消",role:.cancel){}
            Button("移除",role:.destructive){change("detach",["alias":remove])}
        } message:{Text("此操作会一并删除本 App 为该工具保存的钥匙串条目，保留原始登录与 1Password 项。")}
        .alert("移除目标 "+g.target+"？",isPresented:$retiring){
            Button("取消",role:.cancel){}
            Button("移除",role:.destructive){change("retire")}
        } message:{Text("DSH 将不能再委托此目标。项目源码和历史记录会保留。")}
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
    @State private var agreed=false
    @AppStorage("defaultVault") private var vault=""
    var title:String {kind == .attach ? "添加 CLI" : kind == .create ? "新建云端目标":"审阅设置"}
    var valid:Bool {
        if kind == .attach {
            return !alias.isEmpty && binary.hasPrefix("/") && (source=="login" || !variable.isEmpty)
            && (source != "op" || reference.hasPrefix("op://")) && (source != "keychain" || !token.isEmpty)
        }
        if kind == .create {return !domain.isEmpty && !name.isEmpty && !brief.isEmpty}
        return true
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
            if kind == .create {req["name"]=name;req["domain"]=domain;req["brief"]=brief}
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
                if kind == .create {
                    TextField("新目标名，例如 web-staging",text:$name)
                    TextField("独立测试域名，不含 https:// 或 *.",text:$domain)
                    TextField("授权说明，写明可用的测试账号、项目和资源边界。勿填密钥。",text:$brief,axis:.vertical).lineLimit(3...5)
                    Text("沿用此项目的 Git 来源和交付范围，使用独立的临时 HTTPS 地址。由 Codex 自行选用工具，无静态驱动。保存后可添加 CLI。").font(.callout)
                }
                Picker("额外权限",selection:$mode){
                    Text("Ask me").tag("ask")
                    Text("Approve for me").tag("auto")
                    if kind == .configure && g.bindings.isEmpty && g.review != "legacy" {Text("原有后台").tag("legacy")}
                }.pickerStyle(.segmented)
                if mode != "legacy" {
                    Text(mode=="auto" ? "由 Codex 的自动审阅器决定额外权限。新任务和已绑定的 CLI 仍会单独请求许可，除非你选择记住。" :
                         "首个任务与额外权限交给你决定。工作目录内的命令与联网默认可用。可按任务或项目允许 CLI。")
                    if kind == .configure {
                        Toggle("启用本机 Codex 已配置的 MCP 服务",isOn:$mcp)
                        if g.managed {Caution(text:"此目标保留静态驱动。部署动态应用请新建云端目标。")}
                    }
                    Caution(text:"使用本机 Codex 的独立会话和配置。不会继承 Desktop 会话的批准。项目说明约束操作意图，实际权限取决于 CLI、账号和 MCP 的设置。")
                } else {Text("此目标将恢复到原来的非交互后台。")}
            }
            Toggle(kind == .attach ? "我了解工具实际可用的权限" : "我已核对目标和授权范围",isOn:$agreed)
            if !model.problem.isEmpty {Text(verbatim:model.problem).foregroundStyle(Color.amber)}
            HStack {
                Spacer()
                Button("取消"){model.problem="";dismiss()}.keyboardShortcut(.cancelAction)
                Button("保存"){save()}.buttonStyle(.borderedProminent).tint(.sea)
                    .disabled(!valid || !agreed || model.busy)
            }.controlSize(.large).disabled(model.busy)
        }.textFieldStyle(.roundedBorder).padding(25).frame(width:580)
        .onAppear{
            if kind == .configure {mode=g.review=="legacy" ? "ask":g.review;mcp=g.mcp ?? false}
            if !vault.isEmpty {reference="op://"+vault+"/"}
        }
    }
    @ViewBuilder var bindingPanel:some View {
        TextField("命令别名，例如 wrangler",text:$alias)
        HStack{
            TextField("可信 CLI 的绝对路径",text:$binary)
            Button("从 PATH 查找"){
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
            Button("选择…"){
                let panel=NSOpenPanel()
                panel.canChooseDirectories=false
                if panel.runModal() == .OK,let url=panel.url {
                    binary=url.path
                    if alias.isEmpty {alias=url.deletingPathExtension().lastPathComponent.lowercased()}
                }
            }
        }
        Picker("登录来源",selection:$source){
            ForEach(["op","once","keychain","login"],id:\.self){s in Text(sourceName(s)).tag(s)}
        }.pickerStyle(.segmented)
        if source != "login" {
            TextField("该 CLI 接收令牌的环境变量名（大写字母、数字和下划线）",text:$variable)
            if source=="op" {TextField("op://保险库/项目/字段",text:$reference)}
            if source=="keychain" {SecureField("粘贴令牌并存入本机钥匙串",text:$token)}
            Text(source=="op" ? "只保存引用。在调用获准之后，由 Host 通过 op 读取指定字段。" :
                 source=="keychain" ? "使用 Mac 钥匙串。移除绑定时一并删除此 App 保存的条目。":"在待处理中粘贴，单次调用后不保存。")
        } else {
            Text("运行此 CLI 时使用 Mac 用户目录和现有登录。不会自动导入终端的环境变量。")
        }
        Caution(text:"CLI 的真实权限由账号决定，配置、扩展和子进程也可能继承权限。长期许可还可能被工作区内的项目代码使用。仅绑定可信工具和项目。")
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
    @State private var domain=""
    @State private var review="ask"
    @State private var share=false
    @State private var confirm=false
    var valid:Bool {
        !project.isEmpty && !target.isEmpty && !repo.isEmpty && !branch.isEmpty && !brief.isEmpty &&
        (level != "remote" || !domain.isEmpty) && confirm
    }
    func save(){
        let args:[String:Any]=["action":"register","confirm":true,"name":target,"project":project,
            "ref":"refs/heads/"+branch,"repository":repo,"tracking":tracking && repo.hasPrefix("/"),
            "brief":brief,"level":level,"domain":domain,"review":review,"share":share,"scope":share ? "deliver":"inspect"]
        model.invoke(args){dismiss()}
    }
    var body:some View {
        VStack(alignment:.leading,spacing:13){
            Header(name:"添加 Git 项目",hint:"只登记可信来源和长期权限。DSH 每次委托时自行决定任务。")
            HStack{
                TextField("项目名，例如 sample",text:$project)
                TextField("DSH 目标名，例如 sample-mac",text:$target)
            }
            Text("名称使用小写字母、数字和短横线，以字母开头，最多 48 字符。").font(.caption).foregroundStyle(.secondary)
            HStack{
                TextField("本机 Git 仓库绝对路径或 GitHub SSH / HTTPS 地址",text:$repo)
                Button("选择…"){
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
                Text("分支")
                TextField("分支名",text:$branch)
                if repo.hasPrefix("/") {Toggle("读取本地 origin 跟踪分支",isOn:$tracking)}
            }
            Text("私有仓库请选本机 Git 或 Host 已授权的 SSH。GitHub 地址须以 .git 结尾。").font(.caption).foregroundStyle(.secondary)
            Divider()
            Picker("测试范围",selection:$level){
                Text("检查与构建").tag("build")
                Text("本机 HTTPS").tag("local")
                Text("云端 HTTPS").tag("remote")
            }.pickerStyle(.segmented)
            if level=="remote" {
                TextField("非生产预览域名，不含 https:// 或 *.",text:$domain)
                Text("为每个任务生成独立子域名。保存后可添加部署 CLI。").font(.callout)
            }
            TextField("允许操作的测试资源、用途和边界（不要填写任何密钥）",text:$brief,axis:.vertical).lineLimit(3...5)
            Picker("Codex 额外权限",selection:$review){
                Text("Ask me").tag("ask")
                Text("Approve for me").tag("auto")
            }.pickerStyle(.segmented)
            Toggle("允许把文本制品副本交给整个 Cell",isOn:$share)
            Caution(text:"Host 会联网并执行该项目代码。文件清单、摘要和经筛选的命令报告会返回 DSH。此处的项目说明不会缩小云账号本身的权限。")
            Toggle("已检查来源与访问范围，仅授权非生产用途",isOn:$confirm)
            if !model.problem.isEmpty {Text(verbatim:model.problem).foregroundStyle(Color.amber)}
            HStack{
                Spacer()
                Button("取消"){model.problem="";dismiss()}.keyboardShortcut(.cancelAction)
                Button("添加项目"){save()}.buttonStyle(.borderedProminent).tint(.sea).disabled(!valid)
            }.disabled(model.busy).controlSize(.large)
        }.padding(24).textFieldStyle(.roundedBorder).frame(width:590)
    }
}
