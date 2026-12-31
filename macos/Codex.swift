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
            Text(L("Codex returned settings that did not match the requested values; execution stopped before start.",
                   "Codex 返回的配置和指定值不一致，已在执行前停止。")).foregroundStyle(Color.amber)
        }
        if let total=usage.total, let input=usage.input, let output=usage.output {
            Text(L("Tokens \(total) · In \(input) · Out \(output)",
                   "Token 总计 \(total)　输入 \(input)　输出 \(output)"))
                .font(.callout.monospacedDigit()).textSelection(.enabled)
            if let cached=usage.cached, let reasoning=usage.reasoning {
                Text(L("Cached input \(cached) · Reasoning output \(reasoning)",
                       "其中缓存输入 \(cached)，推理输出 \(reasoning)")).font(.caption).foregroundStyle(.secondary)
            }
        }
    }
}

struct Overrides: Decodable {
    var model, effort, tier: String?
    var explain_model, explain_effort: String?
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

struct ExplainSettingsCard: View {
    @ObservedObject var model: Model
    let data: PreferencesData
    @State private var show=false
    var body: some View {
        let effModel = data.global.explain_model ?? data.global.model ?? data.local.model ?? L("Codex default", "Codex 默认模型")
        let effEffort = data.global.explain_effort ?? "low"
        let custom = data.global.explain_model != nil || data.global.explain_effort != nil
        HStack {
            VStack(alignment:.leading,spacing:4) {
                Label(L("Approval Summary (AI)", "审批解读模型（AI）"),systemImage:"sparkles").font(.headline)
                Text(verbatim:effModel+"  ·  "+effEffort).font(.callout).textSelection(.enabled)
                Text(custom
                     ? L("Custom model / effort for pending approval briefs", "已单独配置待处理审批解读的模型或强度")
                     : L("Follows Host Codex model · default effort low", "默认沿用 Host Codex 模型 · 推理强度 low"))
                    .font(.caption).foregroundStyle(.secondary)
            }
            Spacer()
            Button(L("Configure…", "配置…")){show=true}
        }.sheet(isPresented:$show){ ExplainSettingsEditor(model:model,data:data) }
    }
}

struct ExplainSettingsEditor: View {
    @ObservedObject var model: Model
    let data: PreferencesData
    @Environment(\.dismiss) private var dismiss
    @State private var choices:[Catalogue.Choice]=[]
    @State private var loading=false
    @State private var failed=false
    @State private var explainModel=""
    @State private var explainEffort=""

    var inheritedModel: String? { data.global.model ?? data.local.model }
    var selected: Catalogue.Choice? { choices.first { $0.id == (explainModel.isEmpty ? inheritedModel : explainModel) } }
    var effortOptions: [String] { selected?.efforts ?? ["minimal","low","medium","high","xhigh"] }
    var incompatible: Bool {
        guard let c = selected, !c.efforts.isEmpty else { return false }
        let eff = explainEffort.isEmpty ? "low" : explainEffort
        return !c.efforts.contains(eff)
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

    func save() {
        let g = data.global
        var values:[String:Any]=[:]
        if let v = g.model { values["model"] = v }
        if let v = g.effort { values["effort"] = v }
        if let v = g.tier { values["tier"] = v }
        if let v = g.minutes { values["minutes"] = v }
        if let v = g.approval { values["approval"] = v }
        if let v = g.queue { values["queue"] = v }
        if let v = g.hourly { values["hourly"] = v }
        if let v = g.interval { values["interval"] = v }
        if let v = g.accept { values["accept"] = v }
        if let v = g.stages { values["stages"] = v }
        if !explainModel.isEmpty { values["explain_model"] = explainModel }
        if !explainEffort.isEmpty { values["explain_effort"] = explainEffort }
        model.invoke(["action":"preferences","values":values]) {
            model.explanations.removeAll()
            model.explainErrors.removeAll()
            dismiss()
        }
    }

    var body: some View {
        VStack(alignment:.leading,spacing:12) {
            Header(name:L("Approval Summary (AI)", "审批解读模型（AI）"),
                   hint:L("Read-only, tool-less summary for pending requests. Does not affect Host Codex execution.",
                          "仅用于待处理审批卡的只读无工具摘要，不影响 Host Codex 实际执行模型。"))
            Divider()
            HStack {
                Text(L("Model & Reasoning Effort", "模型与推理强度")).font(.headline)
                Spacer()
                if loading { ProgressView().controlSize(.small) }
                Button(L("Refresh models", "刷新可用模型")){ loadModels() }.disabled(loading)
            }
            Picker(L("Summary model", "解读模型"), selection:$explainModel) {
                Text(L("Follow Host Codex · ", "沿用 Host Codex · ") + (inheritedModel ?? L("default", "默认"))).tag("")
                ForEach(choices.map(\.id), id:\.self) { id in Text(verbatim:id).tag(id) }
                if !explainModel.isEmpty && !choices.contains(where:{ $0.id == explainModel }) {
                    Text(verbatim:explainModel).tag(explainModel)
                }
            }
            Picker(L("Reasoning effort", "推理强度"), selection:$explainEffort) {
                Text(L("Default · low", "默认 · low")).tag("")
                ForEach(effortOptions, id:\.self) { e in Text(verbatim:e).tag(e) }
                if !explainEffort.isEmpty && !effortOptions.contains(explainEffort) {
                    Text(verbatim:explainEffort).tag(explainEffort)
                }
            }
            if failed {
                Text(L("Could not load local model list. Existing settings are preserved; check Codex sign-in and refresh.",
                       "无法读取本机模型列表。已保留原设置，请检查 Codex 登录后刷新。")).foregroundStyle(Color.amber)
            }
            if incompatible {
                Text(L("The selected model does not support this reasoning effort.",
                       "当前模型不支持所选推理强度。")).foregroundStyle(Color.amber)
            }
            Text(L("Faster models with low effort keep approval cards snappy. Changing this clears cached summaries.",
                   "使用较快模型配合 low 强度可让审批解读更快弹出。修改后会刷新后续解读缓存。"))
                .font(.callout).foregroundStyle(.secondary)
            Divider()
            if !model.problem.isEmpty { Text(model.problem).foregroundStyle(.red) }
            HStack {
                Button(L("Reset defaults", "恢复默认")) { explainModel = ""; explainEffort = "" }
                Spacer()
                Button(L("Cancel", "取消")) { dismiss() }.keyboardShortcut(.cancelAction)
                Button(L("Save", "保存")) { save() }.keyboardShortcut(.defaultAction).disabled(model.busy || incompatible)
            }
        }.padding(22).frame(width:520).background(Color(nsColor:.windowBackgroundColor))
        .onAppear {
            explainModel = data.global.explain_model ?? ""
            explainEffort = data.global.explain_effort ?? ""
            loadModels()
        }
    }
}

struct CodexButton: View {
    @ObservedObject var model: Model
    let data: PreferencesData
    let grant: Grant?
    @State private var show=false
    var body: some View {
        let project=data.projects[grant?.target ?? ""]
        let name=project?.model ?? data.global.model ?? data.local.model ?? L("Codex default", "Codex 默认模型")
        let effort=project?.effort ?? data.global.effort ?? data.local.effort ?? L("Default effort", "默认强度")
        HStack {
            VStack(alignment:.leading,spacing:4) {
                Label("Host Codex",systemImage:"cpu").font(.headline)
                Text(verbatim:name+"  ·  "+effort).font(.callout).textSelection(.enabled)
                Text(grant == nil
                     ? L("Global defaults · per-project overrides available", "全局默认值 · 项目可单独覆盖")
                     : project == nil ? L("Inherits global settings", "沿用全局设置") : L("Project override active", "已设置项目覆盖"))
                    .font(.caption).foregroundStyle(.secondary)
            }
            Spacer()
            Button(grant == nil ? L("Global settings…", "全局设置…") : L("Project settings…", "项目设置…")){show=true}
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
    var inherit:String {global ? L("Inherit local", "继承本机") : L("Inherit global", "继承全局")}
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
            if let v = data.global.explain_model { values["explain_model"] = v }
            if let v = data.global.explain_effort { values["explain_effort"] = v }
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
            Text(inherit+" · "+(current ?? L("default", "默认"))).tag("")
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
            Header(name:"Host Codex",hint:grant.map{L("Project settings · ", "项目设置 · ")+$0.target} ?? L("Global settings · inherits local Codex by default", "全局设置 · 默认继承本机 Codex"))
            Divider()
            ScrollView {
                VStack(alignment:.leading,spacing:8) {
                    HStack {
                        Text(L("Model & Reasoning", "模型与推理")).font(.headline)
                        Spacer()
                        if loading {ProgressView().controlSize(.small)}
                        Button(L("Refresh models", "刷新可用模型")){loadModels()}.disabled(loading)
                    }
                    selection(L("Model", "模型"),$name,parentName,choices.map(\.id))
                    selection(L("Reasoning effort", "推理强度"),$effort,parentEffort,selected?.efforts ?? ["low","medium","high","xhigh","max","ultra"])
                    selection(L("Service tier", "服务档位"),$tier,parentTier,selected?.tiers ?? ["priority"])
                    if failed { Text(L("Could not load local model list. Existing settings are preserved; check Codex sign-in and refresh.", "无法读取本机模型列表。已保留原设置，请检查 Codex 登录后刷新。")).foregroundStyle(Color.amber) }
                    if incompatible {Text(L("The selected model does not support this effort or tier.", "当前模型不支持所选强度或档位。")).foregroundStyle(Color.amber)}
                    Text(L("Each field inherits independently. Priority tier may increase usage. Verify effective values in job details.", "各项分别继承。priority 可能增加用量。新委托生效后可在任务详情核对。"))
                        .foregroundStyle(.secondary).font(.callout)
                    if global || grant?.runtime=="host-cli" {
                        Divider()
                        Text(L("Mac CLI Time Budget", "Mac CLI 时间预算")).font(.headline)
                        if !global {Toggle(L("Override project limit (global \(parentMinutes) min)", "单独设置本项目时限（全局 \(parentMinutes) 分钟）"),isOn:$customTime)}
                        if global || customTime {amount(L("Run time limit (1–480)", "执行时限（1–480）"),$minutes,1...480,L("min", "分钟"))}
                    }
                    if global {
                        amount(L("In-run approval wait (1–60)", "每次运行中审批（1–60）"),$approval,1...60,L("min", "分钟"))
                        Text(L("Execution timer pauses while waiting for manual approval.", "等待人工审批期间暂停执行计时。")).font(.callout).foregroundStyle(.secondary)
                        amount(L("Queue & initial approval (1–60)", "排队及首次授权（1–60）"),$queue,1...60,L("min", "分钟"))
                        amount(L("Hourly dispatch limit (1–120)", "每小时派发上限（1–120）"),$hourly,1...120,L("/hr", "次"))
                        Divider()
                        Text(L("DSH Progress Updates", "DSH 进度通知")).font(.headline)
                        HStack{
                            Toggle(L("Host accepted", "Host 已接收"),isOn:$accept)
                            Toggle(L("Approval & stage updates", "授权与执行阶段"),isOn:$stages)
                        }
                        amount(L("Periodic heartbeat (0 off, max 60)", "定期反馈（0 关闭，最多 60）"),$interval,0...60,L("min", "分钟"))
                        Text(L("Wakes the requesting DSH session and may increase token usage. Final receipts are always delivered.", "会唤醒发起委托的 DSH 会话，可能增加模型用量。关闭进度通知仍保留最终回执。")).font(.callout).foregroundStyle(.secondary)
                    }
                }.padding(.trailing,10)
            }
            Divider()
            if !model.problem.isEmpty { Text(model.problem).foregroundStyle(.red) }
            HStack{
                Button(global ? L("Reset defaults", "恢复默认") : L("Clear override", "清除覆盖")){load(Overrides())}
                Spacer()
                Button(L("Cancel", "取消")){dismiss()}.keyboardShortcut(.cancelAction)
                Button(L("Save", "保存")){save()}.keyboardShortcut(.defaultAction).disabled(model.busy || !valid)
            }
        }.padding(22).frame(width:540,height:global ? 685 : 460).background(Color(nsColor:.windowBackgroundColor))
        .onAppear {
            load(global ? data.global : data.projects[grant!.target] ?? Overrides())
            loadModels()
        }
    }
}
