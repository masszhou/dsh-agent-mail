import SwiftUI
import AppKit
import UserNotifications

struct WorkItem: Decodable, Identifiable {
    let id, latest, target, goal, status, updated: String
    let spent, budget, turns: Int
    let recovery: String?
    let epoch: Int?
    let claimed: Bool?

    var title: String {
        switch status {
        case "accepted": return "已接收"
        case "running","dispatching": return "执行中"
        case "waiting_cell": return "等待 DSH 补充"
        case "review": return "待 DSH 复核"
        case "accepted_result": return "DSH 已签收"
        case "changes_requested": return "DSH 请求修改"
        case "assigned": return claimed==true ? "DSH 已认领" : "待 DSH 认领"
        case "cell_replied": return "DSH 已回复"
        case "completed","closed": return "已结束"
        case "needs_decision": return "待本人处理"
        case "budget": return "待追加预算"
        case "unknown": return "执行结果待核实"
        case "cancelled": return "已取消"
        case "blocked": return "未完成"
        case "failed": return "失败"
        case "expired": return "已过期"
        default: return status
        }
    }
    static func interval(_ seconds:Int) -> String {
        let n=max(0,seconds)
        if n<60 {return "\(n) 秒"}
        if n%60==0 {return "\(n/60) 分钟"}
        return "\(n/60) 分 \(n%60) 秒"
    }
    var budgetText:String {Self.interval(spent)+" / "+Self.interval(budget)}
}

struct Job: Decodable, Identifiable {
    let id, goal, project, target, state, code, updated, started, summary, revision, trace: String
    let steps, errors, seq: Int
    let report, delivery: Bool
    let work: WorkItem?
    let host_request: Bool?
    var live: Bool { ["accepted","dispatching","running"].contains(state) }
    var paused: Bool { state == "needs_decision" }
    var waitingForCell: Bool { ["HOST_DELEGATED","CELL_INPUT_REQUIRED","CELL_CHECK_REQUIRED"].contains(code) }
    // Work can change hands more than once in the same timestamp tick.
    var detailRevision: String {
        let fields=[id,String(seq),work?.status ?? "",work?.updated ?? "",work?.latest ?? "",String(work?.epoch ?? 0)]
        return fields.joined(separator:".")
    }
    var name: String { project.isEmpty ? target : project }
    var caption: String {
        if host_request==true {
            if code=="CELL_REPLIED" {return "DSH 已回复"}
            return work?.claimed==true ? "DSH 已认领" : "待 DSH 认领"
        }
        if work?.latest==id && work?.status=="accepted_result" {return "DSH 已签收"}
        if work?.latest==id && work?.status=="changes_requested" {return "DSH 请求修改"}
        if code=="BUDGET_REQUIRED" {return "待追加预算"}
        if code=="WAITING_CAPACITY" {return "等待可用额度"}
        if code=="AGENT_INCOMPLETE" {return "部分完成"}
        if code=="CELL_INPUT_REQUIRED" || code=="CELL_CHECK_REQUIRED" {return "等待 DSH"}
        if code=="EXEC_UNCERTAIN" || code.hasPrefix("INTERRUPTED") {return "中断待核实"}
        switch state {
        case "completed": return code == "AGENT_DELIVERED" ? "已交付" : "已完成"
        case "unknown": return "需核实"
        case "accepted": return code == "AWAITING_APPROVAL" ? "待授权" : "已接收"
        case "needs_decision": return code == "HOST_AUTH_REQUIRED" ? "待登录" : "待决策"
        case "dispatching","running":
            if code=="WAITING_TOKEN" { return "待处理凭据" }
            return code.hasPrefix("WAITING_") ? "待授权" : "执行中"
        case "blocked": return "已阻塞"
        case "cancelled": return "已取消"
        case "rejected": return "已拒绝"
        case "expired": return "已过期"
        default: return "失败"
        }
    }
    var color: Color {
        if host_request==true {return code=="CELL_REPLIED" ? .sea:.blue}
        if work?.latest==id && work?.status=="changes_requested" {return .amber}
        return state=="completed" ? .sea : (live ? .blue : .amber)
    }
}
struct Step: Decodable {
    let action, program, output, digest: String
    let exit: Int

    var summary: String {
        let trimmed = program.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !trimmed.isEmpty else { return "命令正文未公开" }
        let body = Self.unwrapShell(trimmed)
        let lines = body
            .components(separatedBy: .newlines)
            .map { $0.trimmingCharacters(in: .whitespaces) }
            .filter { !$0.isEmpty && !$0.hasPrefix("#") }
        let substantive = lines.filter { !Self.isPreamble($0) }
        let chosen = substantive.isEmpty ? lines : substantive
        let compact = chosen
            .map { line in
                line.split(whereSeparator: { $0.isWhitespace })
                    .joined(separator: " ")
                    .trimmingCharacters(in: CharacterSet(charactersIn: "; "))
            }
            .filter { !$0.isEmpty }
            .joined(separator: " ; ")
        let result = compact.isEmpty ? trimmed : compact
        if result.count > 160 {
            return String(result.prefix(159)) + "…"
        }
        return result
    }

    private static func unwrapShell(_ raw: String) -> String {
        let prefixes = [
            "/bin/zsh -lc ", "/bin/zsh -c ", "zsh -lc ", "zsh -c ",
            "/bin/bash -lc ", "/bin/bash -c ", "bash -lc ", "bash -c ",
            "/bin/sh -lc ", "/bin/sh -c ", "sh -lc ", "sh -c ",
        ]
        for prefix in prefixes where raw.hasPrefix(prefix) {
            var rest = String(raw.dropFirst(prefix.count)).trimmingCharacters(in: .whitespacesAndNewlines)
            if rest.count >= 2,
               (rest.hasPrefix("'") && rest.hasSuffix("'")) || (rest.hasPrefix("\"") && rest.hasSuffix("\"")) {
                rest = String(rest.dropFirst().dropLast())
            }
            return rest
        }
        return raw
    }

    private static func isPreamble(_ line: String) -> Bool {
        let norm = line.split(whereSeparator: { $0.isWhitespace })
            .joined(separator: " ")
            .trimmingCharacters(in: CharacterSet(charactersIn: "; "))
        if norm.hasPrefix("umask ") { return true }
        if norm.hasPrefix("set ") {
            let parts = norm.split(separator: " ").dropFirst()
            let allowed = Set(["-e", "-u", "-x", "-o", "-eu", "-euo", "-eo", "-uo", "-eux", "-euxo", "pipefail"])
            if !parts.isEmpty && parts.allSatisfy({ allowed.contains(String($0)) }) { return true }
        }
        return false
    }
}
struct RequestExplanation: Decodable, Equatable {
    let goal, scope, risks: String
    let cached: Bool?
}
struct Entry: Decodable {
    let stamp, code: String
    let permitted_tools:[String]?
    let note:String?
    let generation:Int?
    var title:String {
        ["TASK_TASK":"已批准本次任务","TASK_PROJECT":"已记住项目许可","TASK_PROJECT_ALLOWED":"沿用项目许可",
         "TASK_DENY":"已拒绝委托","TOOL_DENY":"已拒绝工具","TOKEN_DENY":"已拒绝令牌",
         "TASK_WINDOW_TOOLS":"已允许本窗口委托和所选工具","WINDOW_PERMIT":"已补充本窗口许可","TASK_WINDOW":"已允许此窗口的后续委托","TASK_WINDOW_ALLOWED":"沿用窗口许可","TOOL_WINDOW":"已允许此窗口调用工具",
         "WINDOW_SCOPE_ENABLED":"已启用窗口专用授权","WINDOW_SCOPE_DEFAULT":"本窗口使用项目默认授权",
         "WINDOW_REVIEW_OFFERED":"待确认窗口操作范围与工具","WINDOW_RECOVERY_APPROVED":"已批准本次核验与回收",
         "PRODUCTION_REVIEW_OFFERED":"待确认生产变更范围与工具","PRODUCTION_CHANGE_APPROVED":"已批准本次生产变更与所选工具",
         "WINDOW_EVIDENCE_MISSING":"缺少工具核验记录，回收待确认","WINDOW_CLI_EVIDENCE":"已取得回收所需的工具核验记录",
         "WINDOW_RELEASED_UNVERIFIED":"已保留未核实记录，解除本机占用",
         "CREDENTIAL_REVIEW":"请检查 1Password","CREDENTIAL_ONCE":"已确认凭证处理","CREDENTIAL_DENY":"未继续处理凭证",
         "OP_ACCOUNT":"请检查服务账号或钥匙串","OP_UNLOCK":"1Password 需要解锁或授权","OP_FIELD":"1Password 字段不可用","OP_CLI":"op CLI 不可用",
         "OP_REJECTED":"工具报告凭证被拒绝","OP_UNAVAILABLE":"1Password 暂时不可用",
         "OP_TIMEOUT":"1Password 读取超时，请检查系统提示","OP_FIELD_READY":"开窗前已确认凭据可读取",
         "CREDENTIAL_TIMEOUT":"凭据确认已经超时","EXEC_UNCERTAIN":"执行结果待核实",
         "CLI_CLIENT_LOST_BEFORE_START":"等待凭据时调用方退出，本条工具命令未启动",
         "CODEX_REVIEW":"Codex 正在申请权限","TOKEN_REVIEW":"等待单次令牌","TOOL_REVIEW":"等待工具授权",
         "CODEX_ONCE":"已批准一次命令","TOKEN_ONCE":"已提交单次令牌","TOOL_ONCE":"已批准一次工具调用",
         "AUTO_REVIEW_APPROVED":"Codex 自动审阅通过","AUTO_REVIEW_DENIED":"Codex 自动审阅拒绝",
         "WAITING_TOKEN":"等待凭据许可","WAITING_TOOL":"等待工具许可","WAITING_CODEX":"等待命令许可",
         "HOST_CONTINUING":"授权审阅结束","ACCEPTED":"Host 已接收",
         "AWAITING_APPROVAL":"等待任务授权","DISPATCHING":"准备运维会话","OPERATOR_STARTED":"Host Codex 已启动",
         "BUDGET_REQUIRED":"累计执行时间已用完，等待本人追加","CELL_INPUT_REQUIRED":"等待 DSH 补充信息",
         "WAITING_CAPACITY":"本小时执行额度已用完，等待可用额度",
         "CELL_RESPONDED":"DSH 已回复","OWNER_TRANSFERRED":"进度接收会话已切换",
         "HOST_DELEGATED":"Host 已向 DSH 发起委托","CELL_REPLIED":"DSH 已回复",
         "accepted_result":"DSH 已签收","changes_requested":"DSH 请求修改",
         "HOST_PHASE_FAULT":"Host 阶段错误",
         "RUNTIME_ARMED":"已登记本轮执行，结果尚未确认",
         "RUNTIME_TRACE_VERIFIED":"本轮回执与命令记录匹配",
         "RUNTIME_UNCERTAIN":"本轮执行证据待核实，请勿重复执行",
         "HOST_HTTPS_VERIFIED":"Host 已独立验证 HTTPS","HOST_WORKSPACE_REMOVED":"临时工作目录已删除",
         "HOST_STAGE_REMOVED":"预览入口已关闭","HOST_CLI_VERIFIED":"最终检查退出码为 0",
         "AGENT_INCOMPLETE":"已返回部分执行记录，任务未完成","AGENT_EXECUTED":"已返回执行报告","AGENT_DELIVERED":"已返回执行报告和制品",
         "HOST_CLI_WORKING":"Host 已记录命令结果","APPROVAL_DENIED":"委托被拒绝"][code] ?? code
    }
}
struct Detail: Decodable {
    let id: String
    let grant_id: String?
    let window_elevated: Bool?
    let released_unverified: Bool?
    let steps: [Step]
    let events: [Entry]
    let deployment, context: [String]
    let codex: Usage?
    let attachment: Attachment?
}
struct Attachment: Decodable {
    let verified, partial: Bool
    let digest: String
    let files: [File]
    struct File: Decodable {let name,preview:String; let size:Int}
}
struct Request: Decodable, Identifiable {
    let id, nonce, job, target, grant, kind, title, body, expires, alias: String
    let choices: [String]
    let window: Scope?
    let allow_tools:Bool?
    let required_tools:[String]?
    let scope_review:String?
    struct RecoveryReview:Decodable {
        let digest,note:String
        let readers:[String:String]
    }
    let recovery_review:RecoveryReview?
    func answer(_ choice:String)->[String:Any] {
        ["action":"answer","id":id,"nonce":nonce,"choice":choice]
    }
    struct Scope: Decodable {
        let id, action:String
        let expires_at, hard_end:String?
        let minutes, max_minutes:Int
        var title:String {
            ["open":"开启","continue":"继续","extend":"延期","close":"回收"][action] ?? action
        }
    }
}
struct ToolBinding: Decodable, Identifiable {
    let alias, executable, source, variable, reference: String
    let trusted, window_tool: Bool?
    var id: String { alias }
    var credentialLabel:String {
        if source=="op" {return "1Password · "+itemPath}
        return ["login":"本机登录","once":"逐次提供令牌","keychain":"Mac 钥匙串"][source] ?? source
    }
    var permission:String {
        if trusted==true {return "项目已允许"}
        if window_tool==true {return "窗口内允许"}
        return "需授权"
    }
    var itemPath:String {
        String(reference.dropFirst(5)).replacingOccurrences(of:"/",with:"  ›  ")
    }
}
struct ToolCandidate: Decodable, Identifiable {
    let id, alias, original, executable, identity, sha256: String
    func decision(_ g:Grant,approve:Bool)->[String:Any] {
        var result:[String:Any]=["action":approve ? "replace_tool":"discard_tool",
            "target":g.target,"grant":g.id,"alias":alias,"candidate":id]
        if approve {result["confirm"]=true}
        return result
    }
}
struct Grant: Decodable, Identifiable {
    let id, project, target, runtime, scope, brief, domain, review: String
    let managed, remember: Bool
    let inactive_reason: String?
    let staging, remote, production, report, mcp: Bool?
    let ref, repository, tracking, share: String?
    let bindings: [ToolBinding]
    let candidate: ToolCandidate?
    let candidate_issue: Bool?
    let window:Policy?
    let window_task:Bool?
    let window_brief:String?
    let window_only:[String]?
    let window_tools:[String]?
    let window_checks:[String]?
    let window_witnesses:[String]?
    var windowTools:[String] {window_tools ?? window_only ?? []}
    var cleanupTools:Set<String> {Set(window_checks ?? []).union(window_witnesses ?? [])}
    func cleanupLabel(_ alias:String)->String? {
        let report=window_checks?.contains(alias)==true
        let witness=window_witnesses?.contains(alias)==true
        if report && witness {return "回收时须成功调用并提供核验结果"}
        if report {return "回收时须提供核验结果"}
        return witness ? "回收时须成功调用核验":nil
    }
    var hasWindowBrief:Bool {!(window_brief ?? "").trimmingCharacters(in:.whitespacesAndNewlines).isEmpty}
    func windowOnly(_ alias:String)->Bool {window_only?.contains(alias)==true}
    func authority(elevated:Bool)->String {
        elevated ? (window_brief ?? "未获取到本窗口的授权说明，请核对 Host 配置。") : brief
    }
    struct Policy:Decodable {let minutes,max_minutes:Int}
    var isProduction:Bool {production==true}
    var hasPermits:Bool {
        remember || window_task==true || bindings.contains{$0.trusted==true || $0.window_tool==true}
    }
    var environment: String {
        if inactive_reason != nil {return "工具待迁移"}
        if production==true { return "生产运维（逐次审批）" }
        if managed { return "受管静态预览" }
        if remote==true { return "独立远程预览" }
        return staging==true ? "本机 HTTPS" : "检查与构建"
    }
}
// A scoped window or production change is an indivisible decision. Never
// reinterpret an incomplete packet as an ordinary task or fewer permissions.
enum WindowReview {
    case ordinary, unavailable, required(Authorization), production(ProductionAuthorization)
    struct Authorization {
        let scope:Request.Scope
        let recovery:Bool
        let grant:Grant
        let tools:[ToolBinding]
        fileprivate let request:Request
        var title:String {
            if recovery {return "仅批准本次核验与回收"}
            return grant.hasWindowBrief ? "批准本窗口操作与回收" : "按项目范围开窗并回收"
        }
        var payload:[String:Any] {
            var answer=request.answer("window")
            guard grant.hasWindowBrief else {return answer}
            answer["activate_window"]=true
            answer["confirm"]=true
            if let pin=request.recovery_review {answer["recovery_digest"]=pin.digest}
            if !tools.isEmpty {answer["tools"]=tools.map(\.alias)}
            return answer
        }
    }
    struct ProductionAuthorization {
        let grant:Grant
        let tools:[ToolBinding]
        fileprivate let request:Request
        var title:String {"批准本次生产变更"}
        var payload:[String:Any] {
            var answer=request.answer("task")
            answer["authorize_production"]=true
            answer["confirm"]=true
            if !tools.isEmpty {answer["tools"]=tools.map(\.alias)}
            return answer
        }
    }

    init(_ r:Request,grant g:Grant?) {
        let productionTask=r.scope_review=="production" || (r.kind=="task" && g?.production==true)
        if productionTask {
            guard let g, g.production==true, g.id==r.grant, g.target==r.target,
                  r.kind=="task", r.alias.isEmpty, r.allow_tools==true, r.window==nil,
                  r.recovery_review==nil, r.scope_review=="production", r.choices==["deny","task"],
                  let names=r.required_tools, Set(names).count==names.count,
                  names.count==g.bindings.count, Set(names)==Set(g.bindings.map(\.alias)) else {
                self = .unavailable
                return
            }
            let tools=names.compactMap {name in g.bindings.first{$0.alias==name}}
            guard tools.count==names.count else {self = .unavailable;return}
            self = .production(ProductionAuthorization(grant:g,tools:tools,request:r))
            return
        }
        let openTask=r.kind=="task" && r.window?.action=="open"
        guard openTask || r.allow_tools==true || r.scope_review != nil || r.required_tools != nil || r.recovery_review != nil
                || r.choices==["deny","window"] else {
            self = .ordinary
            return
        }
        guard let g, g.id==r.grant, g.target==r.target, g.window != nil,
              r.kind=="task", r.alias.isEmpty, r.allow_tools==true, let w=r.window else {
            self = .unavailable
            return
        }
        if g.window_brief==nil && openTask && w.id==r.job && r.scope_review==nil && r.required_tools==nil && r.recovery_review==nil
                && g.windowTools.isEmpty && g.cleanupTools.isEmpty && (g.window_only ?? []).isEmpty
                && r.choices.contains("deny") && r.choices.contains("window") && r.choices.contains("task") {
            self = .required(Authorization(scope:w,recovery:false,grant:g,tools:[],request:r))
            return
        }
        guard g.hasWindowBrief,r.choices==["deny","window"],let mode=r.scope_review,
              (mode=="open" && w.action=="open" && w.id==r.job)
              || (mode=="recovery" && w.action=="close" && w.id != r.job),
              let names=r.required_tools, Set(names).count==names.count,
              names.count==g.windowTools.count, Set(names)==Set(g.windowTools) else {
            self = .unavailable
            return
        }
        let tools=names.compactMap {name in g.bindings.first{$0.alias==name}}
        let checks=Set(g.window_checks ?? [])
        guard tools.count==names.count,g.cleanupTools.isSubset(of:names),
              checks.isSubset(of:tools.filter{$0.source=="login"}.map(\.alias))
        else {self = .unavailable;return}
        if let pin=r.recovery_review {
            guard mode=="recovery", !pin.note.isEmpty, !pin.readers.isEmpty,
                  pin.digest.count==64, pin.digest.allSatisfy({$0.isHexDigit}),
                  Set(pin.readers.keys).isSubset(of:tools.filter{$0.source=="login"}.map(\.alias)),
                  pin.readers.values.allSatisfy({$0.hasPrefix("/")}) else {self = .unavailable;return}
        }
        self = .required(Authorization(scope:w,recovery:mode=="recovery",grant:g,tools:tools,request:r))
    }
}
struct TestWindow:Decodable,Identifiable,Equatable {
    let id, latest, target, state:String
    let grant, revision:String?
    let expires_at, hard_end:String?
    let elevated:Bool?
    let was_ready:Bool?
    let releasable:String?
    let release_blocker:String?
    var releaseRequest:[String:Any]? {
        guard ["failed","unknown"].contains(state),let review=releasable,!review.isEmpty,
              let grant,!grant.isEmpty,let revision,!revision.isEmpty else {return nil}
        return ["action":"release_unverified","id":id,"latest":latest,"grant":grant,
                "target":target,"revision":revision,"review":review,"confirm":true]
    }
    var releaseBlockerText:String? {
        switch release_blocker {
        case "CLEANUP_SCHEDULED":
            return "Host 已安排自动回收，暂不可解除本机占用。请保持后台在线等待处理，或在任务页取消对应任务后再决定。"
        case "JOB_ACTIVE":
            return "该窗口仍有委托或审批未结束，暂不可解除本机占用。请先完成或取消当前任务。"
        case "UNAVAILABLE":
            return "当前无法核对本窗口的账本记录，暂不可解除本机占用。请刷新并检查后台状态。"
        default:
            return nil
        }
    }
    func matches(_ g:Grant)->Bool {grant==g.id && target==g.target}
    var title:String {
        ["preparing":"准备中","ready":"保留中","unverified":"需重新核验","working":"处理中","closing":"回收中",
         "unknown":"回收待核实","failed":"回收失败"][state] ?? state
    }
    var expired:Bool {
        guard let value=expires_at,let date=ISO8601DateFormatter().date(from:value) else {return false}
        return date<=Date()
    }
    var noticeID:String { "window-"+id+"-"+state }
}
struct GrantIssue: Decodable {
    let target,code:String
    var description:String {
        let reason:String
        switch code {
        case "GRANT_FILE": reason="无法读取授权文件，请核查文件归属及权限"
        case "GRANT_FORMAT": reason="授权记录格式异常，请核查记录及版本"
        case "GRANT_POLICY": reason="项目、工具或操作范围无效，请核对本机配置"
        case "GRANT_CONFLICT": reason="授权名称、路由或计划冲突，请检查重复配置"
        default: reason="请检查本机授权配置"
        }
        let label=target=="?" ? "未识别的目标" : target
        return "\(label) 已停用。\(reason)。\n\(code)"
    }
}

struct Snapshot: Decodable {
    let online, integrated: Bool
    let cleanup:Int?
    let codex: PreferencesData?
    let version: String
    let jobs: [Job]
    let grants: [Grant]
    let pending: [Request]
    let windows:[TestWindow]
    var grant_issues:[GrantIssue]? = nil
    var grantIssues:[GrantIssue] {grant_issues ?? []}
    var warnings:[TestWindow] {
        windows.filter{["failed","unknown"].contains($0.state) || (!online && $0.expired)}
    }
    var candidates: [Grant] { grants.filter{$0.candidate != nil} }
    var waiting: Int { pending.count + jobs.filter(\.paused).count + warnings.count + candidates.count }
    func changeBlocker(_ g:Grant)->String? {
        if !integrated {return "App 和 Host 版本不匹配。请完成升级后再更换程序。"}
        if let w=windows.first(where:{$0.target==g.target && !["closed","released_unverified"].contains($0.state)}) {
            return "窗口 "+String(w.id.prefix(8))+" 尚未结束，需先核实回收。当前程序和授权保持不变。"
        }
        if jobs.contains(where:{$0.target==g.target && ($0.live || $0.paused || ($0.waitingForCell && $0.host_request != true))}) {
            return "此目标还有委托在执行或等待答复。委托结束后才可更换程序。"
        }
        return nil
    }
    var active: [Job] { jobs.filter(\.live) }
    var waitingForCell: Bool { jobs.contains(where: \.waitingForCell) }
    var workerSummary: String {
        if !online {return "服务已停止"}
        if !active.isEmpty {return "服务运行中 · 忙碌"}
        return waitingForCell ? "服务运行中 · 等待 DSH" : "服务运行中 · 空闲"
    }
    var executing: Int { jobs.filter {["running","dispatching"].contains($0.state)}.count }
    static let empty = Snapshot(online:false,integrated:false,cleanup:nil,codex:nil,version:"—",jobs:[],grants:[],pending:[],windows:[])
}
extension Color {
    static var sea: Color { Color(red:0.045,green:0.59,blue:0.50) }
    static var amber: Color { Color(red:0.91,green:0.48,blue:0.12) }
    static var pane: Color { Color(nsColor:.controlBackgroundColor) }
    static var thinLine: Color { Color.primary.opacity(0.11) }
}

enum Page: String, CaseIterable {
    case jobs="任务", approvals="待处理", grants="项目授权", settings="设置"
    var icon: String {
        switch self {
        case .jobs: return "tray.full"
        case .approvals: return "checkmark.shield"
        case .grants: return "key.horizontal"
        case .settings: return "gearshape"
        }
    }
}
func clockText(_ value:String, full:Bool=false) -> String {
    guard let date=ISO8601DateFormatter().date(from:value) else {return value}
    let style = Date.FormatStyle.dateTime.month(.twoDigits).day(.twoDigits).hour().minute()
    return date.formatted(full ? style.second() : style)
}
struct Response: Decodable {
    var failure: String?
}
struct LocalIssue: LocalizedError {
    let code:String
    var errorDescription: String? {
        switch code {
        case "STALE": return "请求已过期、已撤销或已由其他窗口处理。请核对最新状态。"
        case "BUSY": return "有任务或请求尚未结束。请先处理现有审批，再重试。"
        case "WINDOW_ACTIVE": return "请先让 DSH 回收此目标的临时环境，确认回收后再修改项目或工具绑定。"
        case "DUPLICATE":return "该目标已存在，请使用其他名称。"
        case "INVALID_BINDING": return "无法验证工具或凭据来源。请核对绝对路径、变量名及引用。"
        case "KEYCHAIN": return "钥匙串未能完成操作，凭据未保存。"
        case "KEYCHAIN_CLEANUP":return "工具已移除，但钥匙串条目尚未删除。请在设置中重试。"
        case "OP_FAILED":return "未能验证指定字段。请核对引用、比对文字、op CLI 和 1Password 的 App 集成或授权。"
        case "CLI_NOT_FOUND":return "在系统和 Homebrew 路径中未找到此工具。可以点「选择」指定路径。"
        case "INVALID": return "输入不符合要求，请检查必填项。"
        case "UNAVAILABLE": return "本机操作未完成。请检查信箱、服务版本和权限。"
        case "VERSION_MISMATCH": return "App 与 Host 版本不匹配。请完成升级后再审批。"
        case "BAD_DIGEST": return "执行报告与回执的校验值不符，已停止显示。"
        case "PENDING_WORK": return "还有委托正在处理或等待补充，请完成后再停止。"
        case "WORK_CONTROL_UNCONFIRMED": return "DSH 的认领、回复或签收缺少对应回执。请先核对事项记录，避免重复提交。"
        case "UNEXPECTED_SERVICE": return "服务路径或身份不匹配，未更改后台。"
        case "CLI_CHANGED": return "授权工具已变化。请核对可执行文件和项目绑定。"
        case "CANDIDATE_EXISTS": return "此目标已有候选程序。请到「待处理」核对或取消更换。"
        case "WINDOW_EXPIRED": return "本次窗口已经到期，请核对回收记录。"
        case "CREDENTIAL_MANAGER","OP_CLI": return "无法调用凭据管理工具。请检查 1Password 和 op CLI。"
        case "DENIED": return "此操作超出当前授权范围。"
        case "EXPLAIN_FAILED": return "未能生成 AI 解读，请直接核对下方原始请求。"
        case "EXPLAIN_TIMEOUT": return "AI 解读超时，可点击重试或直接核对下方原始请求。"
        default: return "无法读取本机服务。请确认 Agent Mail 后台已安装。"
        }
    }
}
enum Bridge {
    static let executable=Bundle.main.bundleURL.appendingPathComponent("Contents/Helpers/agent-mail")
    static var signature:String {
        Bundle.main.object(forInfoDictionaryKey:"AgentMailSignature") as? String == "certificate"
            ? "证书签名" : "本地临时签名"
    }
    static var root:URL {
        #if TESTING
        if let p=ProcessInfo.processInfo.environment["AM_TEST_ROOT"] {return URL(fileURLWithPath:p)}
        #endif
        return FileManager.default.homeDirectoryForCurrentUser.appendingPathComponent("Library/Application Support/AgentMailbox")
    }
    static func send<T:Decodable>(_ args:[String:Any], _ done:@escaping (Result<T,Error>)->Void) {
        DispatchQueue.global(qos:.userInitiated).async {
            let result=Result<T,Error> {
                guard FileManager.default.isExecutableFile(atPath:executable.path) else {throw LocalIssue(code:"UNAVAILABLE")}
                let p=Process(), input=Pipe(), out=Pipe()
                p.executableURL=executable
                p.arguments=["--root",root.path,"bridge"]
                #if TESTING
                let home=root.deletingLastPathComponent().path
                #else
                let home=FileManager.default.homeDirectoryForCurrentUser.path
                #endif
                p.environment=["HOME":home,"PATH":"/opt/homebrew/bin:/usr/local/bin:/usr/bin:/bin:/usr/sbin:/sbin","LANG":"en_US.UTF-8"]
                p.currentDirectoryURL=executable.deletingLastPathComponent()
                p.standardInput=input; p.standardOutput=out; p.standardError=FileHandle.nullDevice
                let payload=try JSONSerialization.data(withJSONObject:args)
                guard payload.count<=131072 else {throw LocalIssue(code:"INVALID")}
                try p.run()
                try input.fileHandleForWriting.write(contentsOf:payload)
                try input.fileHandleForWriting.close()
                let data=out.fileHandleForReading.readDataToEndOfFile()
                p.waitUntilExit()
                let decoder=JSONDecoder()
                if let failure=(try? decoder.decode(Response.self,from:data))?.failure {throw LocalIssue(code:failure)}
                guard p.terminationStatus==0 else {throw LocalIssue(code:"STATUS")}
                return try decoder.decode(T.self,from:data)
            }
            DispatchQueue.main.async {done(result)}
        }
    }
}

final class Model: ObservableObject {
    @Published var snapshot=Snapshot.empty
    @Published var page=Page.jobs
    @Published var selected:String?
    @Published var detail:Detail?
    @Published var search=""
    @Published var problem=""
    @Published var health=""
    @Published var busy=false
    @Published var updated:Date?
    @Published var notifications=false
    @Published var requesting=false
    @Published var explanations:[String:RequestExplanation]=[:]
    @Published var explaining:Set<String>=[]
    @Published var explainErrors:[String:String]=[:]
    var change:(()->Void)?
    var present:(()->Void)?
    private var polling=false
    private var previouslyLoaded=false
    private var lastSeq=""
    private var seen=Set<String>()
    func notice(_ title:String, _ body:String, _ route:String) {
        guard notifications else {return}
        let content=UNMutableNotificationContent()
        content.title=title; content.body=body
        content.userInfo=["route":route]
        UNUserNotificationCenter.current().add(UNNotificationRequest(identifier:UUID().uuidString,content:content,trigger:nil))
    }
    func notificationsStatus() {
        UNUserNotificationCenter.current().getNotificationSettings { settings in
            DispatchQueue.main.async { self.notifications=[.authorized,.provisional].contains(settings.authorizationStatus) }
        }
    }
    func enableAlerts() {
        UNUserNotificationCenter.current().requestAuthorization(options:[.alert,.sound]) { ok,_ in
            DispatchQueue.main.async {
                self.notifications=ok
                if !ok {self.problem="系统通知尚未获准，请在系统设置中的「通知」查看 Agent Mail。菜单栏仍会显示待处理数。"}
            }
        }
    }
    func refresh(forceDetail:Bool=false) {
        if forceDetail {lastSeq=""}
        guard !polling else {return}
        polling=true
        Bridge.send(["action":"snapshot"]) { (res:Result<Snapshot,Error>) in
            self.polling=false
            switch res {
            case .success(let value):
                self.health=""
                let newCandidates=value.candidates.compactMap{$0.candidate?.id}
                let waiting=Set(value.pending.map(\.id)+value.jobs.filter(\.paused).map{ $0.id+"-"+String($0.seq) }+value.warnings.map(\.noticeID)+newCandidates)
                let ids=Set(value.jobs.map(\.id))
                if self.previouslyLoaded {
                    if value.warnings.contains(where:{!self.seen.contains($0.noticeID)}) {
                        self.notice("Agent Mail · 请核实回收","临时资源可能仍在运行，请查看待处理。","approvals")
                    } else if value.pending.contains(where:{$0.kind=="credential" && !self.seen.contains($0.id)}) {
                        self.notice("Agent Mail · 请检查 1Password","打开待处理，核对需要更新或解锁的条目。","approvals")
                    } else if newCandidates.contains(where:{!self.seen.contains($0)}) {
                        self.notice("Agent Mail · 更换程序待确认","请在「待处理」核对新程序与现有授权范围。","approvals")
                    } else if !waiting.subtracting(self.seen).isEmpty {
                        self.notice("Agent Mail · 需要你确认","打开授权中心查看详情。","approvals")
                    } else if value.jobs.contains(where:{$0.host_request != true && !self.seen.contains($0.id)}) {
                        self.notice("Agent Mail · 收到委托","已收到新的 DSH 任务。","jobs")
                    } else if self.snapshot.jobs.contains(where:{ j in j.code=="HOST_DELEGATED" && value.jobs.contains(where:{$0.id==j.id && $0.code=="CELL_REPLIED"}) }) {
                        self.notice("Agent Mail · DSH 已回复","Host 发出的委托已收到回复。","jobs")
                    } else if self.snapshot.active.contains(where:{ j in value.jobs.contains(where:{$0.id==j.id && !$0.live && !$0.paused}) }) {
                        self.notice("Agent Mail · 任务已更新","请查看执行证据和回收状态。","jobs")
                    }
                }
                self.seen=ids.union(waiting)
                self.previouslyLoaded=true
                self.snapshot=value; self.updated=Date()
                let activeNonces=Set(value.pending.map(\.nonce))
                self.explanations=self.explanations.filter{activeNonces.contains($0.key)}
                self.explaining=self.explaining.intersection(activeNonces)
                self.explainErrors=self.explainErrors.filter{activeNonces.contains($0.key)}
                if self.selected==nil {self.selected=value.jobs.first?.id}
                self.refreshDetail()
            case .failure(let e): self.health=e.localizedDescription
            }
            self.change?()
        }
    }
    func refreshDetail() {
        guard let id=selected,let job=snapshot.jobs.first(where:{$0.id==id}) else {return}
        let requests=snapshot.pending.filter{$0.job==id}.map(\.id)
        let key=job.detailRevision+"."+String(requests.hashValue)
        if key==lastSeq {return}
        lastSeq=key
        if detail?.id != id {detail=nil}
        Bridge.send(["action":"detail","id":id]) { (res:Result<Detail,Error>) in
            guard key==self.lastSeq else {return}
            switch res {
            case .success(let data): self.detail=data
            case .failure(let e): self.detail=nil; self.problem="未能核实此任务的执行记录。"+e.localizedDescription
            }
        }
    }
    func select(_ id:String) {selected=id;refreshDetail()}
    func navigate(_ p:Page){page=p;present?()}
    func explain(_ r:Request, refresh:Bool=false) {
        guard r.kind != "token", r.kind != "credential" else {return}
        guard snapshot.integrated, health.isEmpty else {return}
        guard !explaining.contains(r.nonce) else {return}
        if !refresh, explanations[r.nonce] != nil {return}
        let nonce=r.nonce
        explaining.insert(nonce)
        explainErrors.removeValue(forKey:nonce)
        var req:[String:Any]=["action":"explain_request","id":r.id,"nonce":nonce]
        if refresh {req["refresh"]=true}
        Bridge.send(req) { (res:Result<RequestExplanation,Error>) in
            self.explaining.remove(nonce)
            guard self.snapshot.pending.contains(where:{$0.nonce==nonce}) else {return}
            switch res {
            case .success(let value):
                self.explanations[nonce]=value
                self.explainErrors.removeValue(forKey:nonce)
            case .failure(let e):
                self.explainErrors[nonce]=e.localizedDescription
            }
        }
    }
    func invoke(_ request:[String:Any],then:(()->Void)?=nil) {
        guard !busy else {return}
        busy=true
        Bridge.send(request) { (res:Result<Response,Error>) in
            self.busy=false
            switch res {
            case .success: self.lastSeq="";then?();self.refresh()
            case .failure(let e): self.problem=e.localizedDescription;self.refresh()
            }
        }
    }
}
