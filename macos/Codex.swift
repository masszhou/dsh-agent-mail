import SwiftUI

struct Usage: Decodable {
    let model, effort, tier: String?
    let input, output, cached, reasoning, total, minutes: Int?
    let mismatch: Bool?
}
struct UsageView: View {
    let usage: Usage
    var body: some View {
        if let model=usage.model {
            Label([model, usage.effort, usage.tier].compactMap{$0}.joined(separator:"  ·  "),
                  systemImage:"cpu").font(.callout).textSelection(.enabled)
        }
        if usage.mismatch == true {
            Text("Codex 返回的配置和指定值不一致，已在执行前停止。").foregroundStyle(Color.amber)
        }
        if let total=usage.total, let input=usage.input, let output=usage.output {
            Text("Token 总计 \(total)　输入 \(input)　输出 \(output)")
                .font(.callout.monospacedDigit()).textSelection(.enabled)
            if let cached=usage.cached, let reasoning=usage.reasoning {
                Text("其中缓存输入 \(cached)，推理输出 \(reasoning)").font(.caption).foregroundStyle(.secondary)
            }
        }
    }
}

struct Overrides: Decodable {
    var model, effort, tier: String?
    var minutes, approval, queue, interval, hourly: Int?
    var accept, stages: Bool?
}
struct PreferencesData: Decodable {
    let local, global, defaults: Overrides
    let projects: [String:Overrides]
}
struct Catalogue: Decodable {
    struct Choice: Decodable, Identifiable {
        let id:String
        let efforts, tiers:[String]
    }
    let models:[Choice]
}
struct CodexButton: View {
    @ObservedObject var model: Model
    let data: PreferencesData
    let grant: Grant?
    @State private var show=false
    var body: some View {
        let project=data.projects[grant?.target ?? ""]
        let name=project?.model ?? data.global.model ?? data.local.model ?? "Codex 默认模型"
        let effort=project?.effort ?? data.global.effort ?? data.local.effort ?? "默认强度"
        HStack {
            VStack(alignment:.leading,spacing:4) {
                Label("Host Codex",systemImage:"cpu").font(.headline)
                Text(verbatim:name+"  ·  "+effort).font(.callout).textSelection(.enabled)
                Text(grant == nil ? "全局默认值 · 项目可单独覆盖" : project == nil ? "沿用全局设置" : "已设置项目覆盖")
                    .font(.caption).foregroundStyle(.secondary)
            }
            Spacer()
            Button(grant == nil ? "全局设置…" : "项目设置…"){show=true}
        }.sheet(isPresented:$show){ CodexEditor(model:model,data:data,grant:grant) }
    }
}

struct CodexEditor:View {
    @ObservedObject var model: Model
    let data: PreferencesData
    let grant:Grant?
    @Environment(\.dismiss) private var dismiss
    @State private var choices:[Catalogue.Choice]=[]
    @State private var loading=false
    @State private var failed=false
    @State private var name=""
    @State private var effort=""
    @State private var tier=""
    @State private var minutes=120
    @State private var approval=15
    @State private var queue=60
    @State private var interval=5
    @State private var hourly=12
    @State private var accept=true
    @State private var stages=true
    @State private var customTime=false
    var global:Bool {grant == nil}
    var inherit:String {global ? "继承本机" : "继承全局"}
    var parentName:String? {global ? data.local.model : data.global.model ?? data.local.model}
    var parentEffort:String? {global ? data.local.effort : data.global.effort ?? data.local.effort}
    var parentTier:String? {global ? data.local.tier : data.global.tier ?? data.local.tier}
    var parentMinutes:Int {data.global.minutes ?? data.defaults.minutes ?? 120}
    var selected:Catalogue.Choice? {choices.first{$0.id == (name.isEmpty ? parentName : name)}}
    var incompatible: Bool {
        guard let c=selected else {return false}
        let effective=effort.isEmpty ? (parentEffort ?? "") : effort
        return (!effective.isEmpty && !c.efforts.isEmpty && !c.efforts.contains(effective)) ||
            (!tier.isEmpty && !c.tiers.contains(tier))
    }
    func loadModels() {
        loading=true
        Bridge.send(["action":"models"]) { (res:Result<Catalogue,Error>) in
            loading=false
            switch res {
            case .success(let value): choices=value.models; failed=choices.isEmpty
            case .failure: failed=true
            }
        }
    }
    func load(_ value:Overrides) {
        name=value.model ?? ""; effort=value.effort ?? ""; tier=value.tier ?? ""
        customTime=value.minutes != nil
        minutes=value.minutes ?? (global ? data.defaults.minutes ?? 120 : parentMinutes)
        approval=value.approval ?? data.defaults.approval ?? 15
        queue=value.queue ?? data.defaults.queue ?? 60
        hourly=value.hourly ?? data.defaults.hourly ?? 12
        interval=value.interval ?? data.defaults.interval ?? 5
        accept=value.accept ?? true; stages=value.stages ?? true
    }
    func save() {
        var values:[String:Any]=[:]
        if global {
            values=["approval":approval,"queue":queue,"hourly":hourly,"accept":accept,"stages":stages,"interval":interval]
        }
        if global || customTime {values["minutes"]=minutes}
        if !name.isEmpty {values["model"]=name}
        if !effort.isEmpty {values["effort"]=effort}
        if !tier.isEmpty {values["tier"]=tier}
        var command:[String:Any]=["action":"preferences","values":values]
        if let g=grant {command["grant"]=g.id;command["target"]=g.target}
        model.invoke(command){dismiss()}
    }
    func selection(_ title:String,_ value:Binding<String>,_ current:String?,_ options:[String])->some View {
        Picker(title,selection:value){
            Text(inherit+" · "+(current ?? "默认")).tag("")
            ForEach(options,id:\.self){name in Text(verbatim:name).tag(name)}
            if !value.wrappedValue.isEmpty && !options.contains(value.wrappedValue) {
                Text(verbatim:value.wrappedValue).tag(value.wrappedValue)
            }
        }
    }
    func amount(_ title:String,_ number:Binding<Int>,_ range:ClosedRange<Int>,_ unit:String)->some View {
        HStack {
            Text(title)
            Spacer()
            TextField(title,value:number,format:.number).labelsHidden().frame(width:58).multilineTextAlignment(.trailing)
                .textFieldStyle(.roundedBorder)
            Stepper(title,value:number,in:range).labelsHidden()
            Text(unit).frame(width:45,alignment:.leading)
        }
    }
    var valid:Bool {
        !incompatible && (1...480).contains(minutes) && (1...60).contains(queue) &&
        (1...60).contains(approval) && (1...120).contains(hourly) && (0...60).contains(interval)
    }
    var body: some View {
        VStack(alignment:.leading,spacing:12) {
            Header(name:"Host Codex",hint:grant.map{"项目设置 · "+$0.target} ?? "全局设置 · 默认继承本机 Codex")
            Divider()
            ScrollView {
                VStack(alignment:.leading,spacing:8) {
                    HStack {
                        Text("模型与推理").font(.headline)
                        Spacer()
                        if loading {ProgressView().controlSize(.small)}
                        Button("刷新可用模型"){loadModels()}.disabled(loading)
                    }
                    selection("模型",$name,parentName,choices.map(\.id))
                    selection("推理强度",$effort,parentEffort,selected?.efforts ?? ["low","medium","high","xhigh","max","ultra"])
                    selection("服务档位",$tier,parentTier,selected?.tiers ?? ["priority"])
                    if failed { Text("无法读取本机模型列表。已保留原设置，请检查 Codex 登录后刷新。").foregroundStyle(Color.amber) }
                    if incompatible {Text("当前模型不支持所选强度或档位。").foregroundStyle(Color.amber)}
                    Text("各项分别继承。priority 可能增加用量。新委托生效后可在任务详情核对。")
                        .foregroundStyle(.secondary).font(.callout)
                    if global || grant?.runtime=="host-cli" {
                        Divider()
                        Text("Mac CLI 时间预算").font(.headline)
                        if !global {Toggle("单独设置本项目时限（全局 \(parentMinutes) 分钟）",isOn:$customTime)}
                        if global || customTime {amount("执行时限（1–480）",$minutes,1...480,"分钟")}
                    }
                    if global {
                        amount("每次运行中审批（1–60）",$approval,1...60,"分钟")
                        Text("等待人工审批期间暂停执行计时。").font(.callout).foregroundStyle(.secondary)
                        amount("排队及首次授权（1–60）",$queue,1...60,"分钟")
                        amount("每小时派发上限（1–120）",$hourly,1...120,"次")
                        Divider()
                        Text("DSH 进度通知").font(.headline)
                        HStack{
                            Toggle("Host 已接收",isOn:$accept)
                            Toggle("授权与执行阶段",isOn:$stages)
                        }
                        amount("定期反馈（0 关闭，最多 60）",$interval,0...60,"分钟")
                        Text("会唤醒发起委托的 DSH 会话，可能增加模型用量。关闭进度通知仍保留最终回执。").font(.callout).foregroundStyle(.secondary)
                    }
                }.padding(.trailing,10)
            }
            Divider()
            if !model.problem.isEmpty { Text(model.problem).foregroundStyle(.red) }
            HStack{
                Button(global ? "恢复默认" : "清除覆盖"){load(Overrides())}
                Spacer()
                Button("取消"){dismiss()}.keyboardShortcut(.cancelAction)
                Button("保存"){save()}.keyboardShortcut(.defaultAction).disabled(model.busy || !valid)
            }
        }.padding(22).frame(width:540,height:global ? 685 : 460).background(Color(nsColor:.windowBackgroundColor))
        .onAppear {
            load(global ? data.global : data.projects[grant!.target] ?? Overrides())
            loadModels()
        }
    }
}
