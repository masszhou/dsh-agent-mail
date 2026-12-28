import SwiftUI

struct ReviewList:View {
    @ObservedObject var model:Model
    var body:some View {
        let s=model.snapshot
        if s.waiting==0 {
            Blank(icon:"checkmark.shield",title:"暂无待处理请求",hint:"新的委托、命令授权、登录和产品决策会出现在这里。")
        } else {
            ScrollView {
                LazyVStack(alignment:.leading,spacing:17){
                    Header(name:"待处理",hint:"所有决定只在 Mac 上生效。请核对目标、来源与操作范围。")
                    ForEach(s.pending){r in
                        ReviewCard(model:model,r:r).id(r.nonce)
                    }
                    ForEach(s.jobs.filter(\.paused)){j in
                        PausedCard(model:model,j:j).id(j.id+String(j.seq))
                    }
                }.padding(24)
            }
        }
    }
}
struct ReviewCard:View {
    @ObservedObject var model:Model
    let r:Request
    @State private var token=""
    @State private var extended=""
    @State private var expanded=false
    var g:Grant? {model.snapshot.grants.first{$0.id==r.grant}}
    var isTool:Bool {r.kind=="tool"}
    func caption(_ choice:String)->String {
        switch choice {
        case "once": return r.kind=="permissions" ? "允许本轮" : r.kind=="token" ? "仅使用一次" : "允许一次"
        case "task": return isTool ? "任务内允许此工具":"允许此任务"
        case "project":return isTool ? "项目内允许此工具…":"自动接受此项目…"
        case "session":return "允许本次会话…"
        default:return "拒绝"
        }
    }
    func decide(_ choice:String) {
        var request:[String:Any]=["action":"answer","id":r.id,"nonce":r.nonce,"choice":choice]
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
            if let grant=g {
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
                Text(verbatim:grant.brief).font(.callout).foregroundStyle(.secondary).textSelection(.enabled)
                if !grant.domain.isEmpty {Text(verbatim:"*."+grant.domain).font(.callout.monospaced())}
                if !grant.bindings.isEmpty {
                    Text("可申请的工具 · "+grant.bindings.map{$0.alias+($0.trusted==true ? "（已允许）":"")}.joined(separator:"、"))
                        .font(.callout)
                }
            }
            Divider()
            Text(r.kind=="task" ? "DSH 的请求 · 请独立审阅":"本次请求的原文").font(.headline)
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
                Caution(text:"工具可能加载项目配置、扩展和子进程。它们能使用该账号的实际权限。按任务或项目允许后，工作区内运行的项目代码也能用其他参数调用此工具。")
            } else if r.kind=="task" {
                Caution(text:"允许后，Codex 可以在任务目录运行代码并联网。额外权限按审阅模式处理。CLI 登录由你另行授权。")
            } else if r.kind=="permissions" {
                Caution(text:"目录或网络权限适用于这轮 Codex 执行中的多条命令。")
            }
            HStack{
                Button("拒绝",role:.destructive){decide("deny")}
                Spacer()
                ForEach(r.choices.filter{$0 != "deny" && $0 != r.choices[1] && !(r.kind=="permissions" && $0=="session")},id:\.self){c in
                    Button(caption(c)){
                        if ["session","project"].contains(c) {extended=c} else {decide(c)}
                    }
                }
                Button(caption(r.choices[1])){decide(r.choices[1])}
                    .buttonStyle(.borderedProminent).tint(.sea)
                    .disabled(g==nil || (r.kind=="token" && token.isEmpty))
            }.controlSize(.large).disabled(model.busy || !model.health.isEmpty || !model.snapshot.online)
        }.panel(20)
        .alert(extended=="session" ? "扩大到此 Codex 会话？":"为此目标记住许可？",
               isPresented:Binding(get:{!extended.isEmpty},set:{if !$0 {extended=""}}),presenting:extended){scope in
            Button("取消",role:.cancel){}
            Button("确认允许"){decide(scope)}
        } message:{ _ in
            Text(extended=="session" ? "本次任务的 Codex 会话可以复用该权限。":isTool ?
                 "此目标以后的任务也能调用该工具，可更改参数并使用其实际账号权限。可从项目授权撤销。":
                 "此目标下未来的委托，包括新提交的源码，将直接执行。工具仍按各自的授权处理。在项目授权中可以取消。")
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
