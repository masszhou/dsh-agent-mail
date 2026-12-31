import SwiftUI
import AppKit
import UserNotifications

enum AppLanguage: String, CaseIterable, Identifiable {
    case en = "en"
    case zh = "zh"
    var id: String { rawValue }
    var displayName: String { self == .en ? "English" : "简体中文" }
    static var current: AppLanguage {
        get {
            AppLanguage(rawValue: UserDefaults.standard.string(forKey: "uiLanguage") ?? "en") ?? .en
        }
        set {
            UserDefaults.standard.set(newValue.rawValue, forKey: "uiLanguage")
        }
    }
}

func L(_ en: String, _ zh: String) -> String {
    AppLanguage.current == .en ? en : zh
}

struct WorkItem: Decodable, Identifiable {
    let id, latest, target, goal, status, updated: String
    let spent, budget, turns: Int
    let recovery: String?
    let epoch: Int?
    let claimed: Bool?

    var title: String {
        switch status {
        case "accepted": return L("Accepted", "已接收")
        case "running","dispatching": return L("Running", "执行中")
        case "waiting_cell": return L("Waiting for DSH", "等待 DSH 补充")
        case "review": return L("Pending DSH review", "待 DSH 复核")
        case "accepted_result": return L("Signed off by DSH", "DSH 已签收")
        case "changes_requested": return L("Changes requested", "DSH 请求修改")
        case "assigned": return claimed==true ? L("Claimed by DSH", "DSH 已认领") : L("Waiting for DSH claim", "待 DSH 认领")
        case "cell_replied": return L("DSH replied", "DSH 已回复")
        case "completed","closed": return L("Completed", "已结束")
        case "needs_decision": return L("Action required", "待本人处理")
        case "budget": return L("Needs budget", "待追加预算")
        case "unknown": return L("Unverified result", "执行结果待核实")
        case "cancelled": return L("Cancelled", "已取消")
        case "blocked": return L("Blocked", "未完成")
        case "failed": return L("Failed", "失败")
        case "expired": return L("Expired", "已过期")
        default: return status
        }
    }
    static func interval(_ seconds:Int) -> String {
        let n=max(0,seconds)
        if n<60 {return L("\(n)s", "\(n) 秒")}
        if n%60==0 {return L("\(n/60) min", "\(n/60) 分钟")}
        return L("\(n/60)m \(n%60)s", "\(n/60) 分 \(n%60) 秒")
    }
    var budgetText:String {Self.interval(spent)+" / "+Self.interval(budget)}
}

struct Job: Decodable, Identifiable {
    let id, goal, project, target, state, code, updated, started, summary, revision, trace: String
    let steps, errors, seq: Int
    let report, delivery: Bool
    let work: WorkItem?
    let host_request: Bool?
    var live_seq: String? = nil
    var live: Bool { ["accepted","dispatching","running"].contains(state) }
    var paused: Bool { state == "needs_decision" }
    var waitingForCell: Bool { ["HOST_DELEGATED","CELL_INPUT_REQUIRED","CELL_CHECK_REQUIRED"].contains(code) }
    // Work can change hands more than once in the same timestamp tick.
    var detailRevision: String {
        let fields=[id,String(seq),String(steps),live_seq ?? "",work?.status ?? "",work?.updated ?? "",work?.latest ?? "",String(work?.epoch ?? 0)]
        return fields.joined(separator:".")
    }
    var name: String { project.isEmpty ? target : project }

    var cleanGoal: String {
        var text = goal.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !text.isEmpty else { return "" }
        while text.lowercased().hasPrefix("timeline:") {
            if let range = text.range(of: #"(?i)^timeline:[^\n。]*?(?:\.\s+|。|\n|$)"#, options: .regularExpression) {
                text = String(text[range.upperBound...]).trimmingCharacters(in: .whitespacesAndNewlines)
            } else {
                break
            }
        }
        return text
    }

    var displayTitle: String {
        let cleaned = cleanGoal
            .split(whereSeparator: { $0.isWhitespace })
            .joined(separator: " ")
        guard !cleaned.isEmpty else { return name }
        let parts = Self.splitClauses(cleaned)
        var picked = parts.first ?? cleaned
        if parts.count > 1 {
            for candidate in parts {
                if !Self.isStatusLeadIn(candidate) {
                    picked = candidate
                    break
                }
            }
        }
        picked = Self.stripCeremony(picked)
        if picked.isEmpty { picked = cleaned }
        if picked.count > 64 {
            return String(picked.prefix(63)) + "…"
        }
        return picked
    }

    private static func splitClauses(_ text: String) -> [String] {
        var result: [String] = []
        var cur = ""
        let chars = Array(text)
        var i = 0
        while i < chars.count {
            let c = chars[i]
            if c == "。" || c == "\n" {
                let s = cur.trimmingCharacters(in: .whitespacesAndNewlines)
                if !s.isEmpty { result.append(s) }
                cur = ""
                i += 1
                continue
            }
            if c == ".", i + 1 < chars.count, chars[i + 1] == " " {
                let s = cur.trimmingCharacters(in: .whitespacesAndNewlines)
                if !s.isEmpty { result.append(s) }
                cur = ""
                i += 2
                continue
            }
            cur.append(c)
            i += 1
        }
        let tail = cur.trimmingCharacters(in: .whitespacesAndNewlines)
        if !tail.isEmpty { result.append(tail) }
        return result
    }

    private static func isStatusLeadIn(_ clause: String) -> Bool {
        let prefixes = [
            "负责人已", "上轮确认", "上一轮确认", "已确认停服", "本次仅", "第一阶段",
            "Owner has already", "Owner confirmed", "Previous run confirmed"
        ]
        if clause.count <= 28 && prefixes.contains(where: { clause.hasPrefix($0) }) {
            return true
        }
        return false
    }

    private static func stripCeremony(_ text: String) -> String {
        var s = text.trimmingCharacters(in: .whitespacesAndNewlines)
        let prefixes = [
            "第一阶段，", "第一阶段:", "第一阶段：",
            "请仅在 Host App 本次审阅通过后，",
            "请仅在 Host App 本次审阅通过后",
            "请在 Host App 本次生产总审批通过后，",
            "请在 Host App 本次审阅通过后，",
            "请经本次 Host App 生产总审批后，",
            "仅在本次 Host App 审阅后，",
            "仅在本次 Host App 审阅通过后，",
            "按本次实际授权，",
            "在唯一一笔获批窗口内",
            "在唯一一笔获批窗口",
            "Only after this Host App approval, ",
            "Only after Host App review, ",
            "After this Host App approval, ",
        ]
        var changed = true
        while changed {
            changed = false
            for p in prefixes where s.hasPrefix(p) {
                s = String(s.dropFirst(p.count)).trimmingCharacters(in: CharacterSet(charactersIn: " ,，：:"))
                changed = true
            }
        }
        return s
    }

    var caption: String {
        if host_request==true {
            if code=="CELL_REPLIED" {return L("DSH replied", "DSH 已回复")}
            return work?.claimed==true ? L("Claimed by DSH", "DSH 已认领") : L("Waiting for DSH", "待 DSH 认领")
        }
        if work?.latest==id && work?.status=="accepted_result" {return L("Signed off", "DSH 已签收")}
        if work?.latest==id && work?.status=="changes_requested" {return L("Changes requested", "DSH 请求修改")}
        if code=="BUDGET_REQUIRED" {return L("Needs budget", "待追加预算")}
        if code=="WAITING_CAPACITY" {return L("Waiting quota", "等待可用额度")}
        if code=="AGENT_INCOMPLETE" {return L("Partial", "部分完成")}
        if code=="CELL_INPUT_REQUIRED" || code=="CELL_CHECK_REQUIRED" {return L("Waiting DSH", "等待 DSH")}
        if code=="EXEC_UNCERTAIN" || code.hasPrefix("INTERRUPTED") {return L("Interrupted", "中断待核实")}
        switch state {
        case "completed": return code == "AGENT_DELIVERED" ? L("Delivered", "已交付") : L("Completed", "已完成")
        case "unknown": return L("Unverified", "需核实")
        case "accepted": return code == "AWAITING_APPROVAL" ? L("Needs approval", "待授权") : L("Accepted", "已接收")
        case "needs_decision": return code == "HOST_AUTH_REQUIRED" ? L("Needs sign-in", "待登录") : L("Needs decision", "待决策")
        case "dispatching","running":
            if code=="WAITING_TOKEN" { return L("Needs credential", "待处理凭据") }
            return code.hasPrefix("WAITING_") ? L("Needs approval", "待授权") : L("Running", "执行中")
        case "blocked": return L("Blocked", "已阻塞")
        case "cancelled": return L("Cancelled", "已取消")
        case "rejected": return L("Denied", "已拒绝")
        case "expired": return L("Expired", "已过期")
        default: return L("Failed", "失败")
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
    var status: String? = nil
    var started_at: String? = nil
    var elapsed_ms: Int? = nil

    var isRunning: Bool { status == "running" }
    var isDeclined: Bool { status == "declined" }
    var elapsedText: String? {
        guard let ms = elapsed_ms else { return nil }
        if ms < 1000 { return "\(ms) ms" }
        let sec = Double(ms) / 1000.0
        return String(format: "%.1fs", sec)
    }

    var summary: String {
        let trimmed = program.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !trimmed.isEmpty else { return L("Command hidden", "命令正文未公开") }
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
    let decision, impact, watch_out: String
    let actions: [String]
    let model, effort: String?
    let cached: Bool?
}
struct Entry: Decodable {
    let stamp, code: String
    let permitted_tools:[String]?
    let note:String?
    let generation:Int?
    var title:String {
        if AppLanguage.current == .en {
            return ["TASK_TASK":"Approved this task","TASK_PROJECT":"Remembered project approval","TASK_PROJECT_ALLOWED":"Reused project approval",
             "TASK_DENY":"Delegation denied","TOOL_DENY":"Tool denied","TOKEN_DENY":"Token denied",
             "TASK_WINDOW_TOOLS":"Approved window task and selected tools","WINDOW_PERMIT":"Added window permissions","TASK_WINDOW":"Allowed future window delegations","TASK_WINDOW_ALLOWED":"Reused window approval","TOOL_WINDOW":"Allowed tool for this window",
             "WINDOW_SCOPE_ENABLED":"Enabled dedicated window scope","WINDOW_SCOPE_DEFAULT":"Using default project scope",
             "WINDOW_REVIEW_OFFERED":"Pending window scope & tool review","WINDOW_RECOVERY_APPROVED":"Approved cleanup & verification",
             "PRODUCTION_REVIEW_OFFERED":"Pending production scope & tool review","PRODUCTION_CHANGE_APPROVED":"Approved single-run production change & tools",
             "WINDOW_EVIDENCE_MISSING":"Missing tool cleanup evidence","WINDOW_CLI_EVIDENCE":"Collected required cleanup evidence",
             "WINDOW_RELEASED_UNVERIFIED":"Released local reservation (unverified)",
             "CREDENTIAL_REVIEW":"Check 1Password","CREDENTIAL_ONCE":"Credential issue resolved","CREDENTIAL_DENY":"Credential recovery declined",
             "OP_ACCOUNT":"Check service account or Keychain","OP_UNLOCK":"1Password requires unlock or authorization","OP_FIELD":"1Password field unavailable","OP_CLI":"op CLI unavailable",
             "OP_REJECTED":"Tool reported rejected credential","OP_UNAVAILABLE":"1Password temporarily unavailable",
             "OP_TIMEOUT":"1Password read timed out","OP_FIELD_READY":"Verified 1Password field before launch",
             "CREDENTIAL_TIMEOUT":"Credential review timed out","EXEC_UNCERTAIN":"Execution outcome uncertain",
             "CLI_CLIENT_LOST_BEFORE_START":"Caller exited while waiting for credential","CODEX_REVIEW":"Codex requested permissions",
             "TOKEN_REVIEW":"Waiting for one-time token","TOOL_REVIEW":"Waiting for tool approval",
             "CODEX_ONCE":"Approved one command","TOKEN_ONCE":"Submitted one-time token","TOOL_ONCE":"Approved one tool call",
             "AUTO_REVIEW_APPROVED":"Codex auto-review approved","AUTO_REVIEW_DENIED":"Codex auto-review denied",
             "WAITING_TOKEN":"Waiting for credential","WAITING_TOOL":"Waiting for tool approval","WAITING_CODEX":"Waiting for command approval",
             "HOST_CONTINUING":"Approval review completed","ACCEPTED":"Host accepted",
             "AWAITING_APPROVAL":"Waiting for task approval","DISPATCHING":"Preparing operations session","OPERATOR_STARTED":"Host Codex started",
             "BUDGET_REQUIRED":"Time budget exhausted; awaiting extension","CELL_INPUT_REQUIRED":"Waiting for DSH input",
             "WAITING_CAPACITY":"Hourly dispatch quota reached","CELL_RESPONDED":"DSH replied",
             "OWNER_TRANSFERRED":"Progress owner transferred","HOST_DELEGATED":"Host delegated to DSH","CELL_REPLIED":"DSH replied",
             "accepted_result":"Signed off by DSH","changes_requested":"DSH requested changes",
             "HOST_PHASE_FAULT":"Host phase fault",
             "RUNTIME_ARMED":"Run registered; outcome not yet confirmed",
             "RUNTIME_TRACE_VERIFIED":"Receipt matches recorded commands",
             "RUNTIME_UNCERTAIN":"Run evidence unverified — do not replay",
             "HOST_HTTPS_VERIFIED":"Host independently verified HTTPS","HOST_WORKSPACE_REMOVED":"Temporary workspace removed",
             "HOST_STAGE_REMOVED":"Preview withdrawn","HOST_CLI_VERIFIED":"Final check exited 0",
             "AGENT_INCOMPLETE":"Returned partial report (incomplete)","AGENT_EXECUTED":"Returned execution report","AGENT_DELIVERED":"Returned report and artifacts",
             "HOST_CLI_WORKING":"Host recorded command output","APPROVAL_DENIED":"Delegation denied"][code] ?? code
        }
        return ["TASK_TASK":"已批准本次任务","TASK_PROJECT":"已记住项目许可","TASK_PROJECT_ALLOWED":"沿用项目许可",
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
    let live: Bool?
    let steps: [Step]
    let events: [Entry]
    let deployment, context: [String]
    let codex: Usage?
    let attachment: Attachment?
}
struct HostPolicy: Decodable {
    struct Filesystem: Decodable {
        struct GrantDir: Decodable, Identifiable {
            let target, project: String
            let paths: [String]
            var id: String { target }
        }
        let writable, readonly_system, denied: [String]
        let readonly_grants: [GrantDir]
    }
    struct DeniedRuntime: Decodable, Identifiable {
        let path: String
        let present: Bool
        var id: String { path }
    }
    struct BoundCLI: Decodable, Identifiable {
        let target, project, alias, executable, source, variable: String
        let production, trusted, window_tool: Bool
        var id: String { target + ":" + alias }
    }
    let codex_binary, execution_model, execution_effort, explain_model, explain_effort: String
    let network_enabled, model_guard_active: Bool
    var strict_allowlist_active: Bool? = nil
    var ops_allowlist: [String]? = nil
    var denied_compilers: [String]? = nil
    var denied_package_managers: [String]? = nil
    var denied_js_runtimes: [String]? = nil
    let shell_path, denied_patterns: [String]
    let filesystem: Filesystem
    let denied_model_runtimes: [DeniedRuntime]
    let bound_clis: [BoundCLI]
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
            if AppLanguage.current == .en {
                return ["open":"Open","continue":"Continue","extend":"Extend","close":"Close"][action] ?? action
            }
            return ["open":"开启","continue":"继续","extend":"延期","close":"回收"][action] ?? action
        }
    }
}
struct ToolBinding: Decodable, Identifiable {
    let alias, executable, source, variable, reference: String
    let trusted, window_tool: Bool?
    var id: String { alias }
    var credentialLabel:String {
        if source=="op" {return "1Password · "+itemPath}
        if AppLanguage.current == .en {
            return ["login":"Local login","once":"Paste each time","keychain":"macOS Keychain"][source] ?? source
        }
        return ["login":"本机登录","once":"逐次提供令牌","keychain":"Mac 钥匙串"][source] ?? source
    }
    var permission:String {
        if trusted==true {return L("Allowed for project", "项目已允许")}
        if window_tool==true {return L("Allowed in window", "窗口内允许")}
        return L("Approval required", "需授权")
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
        if report && witness {return L("Must succeed and report cleanup proof", "回收时须成功调用并提供核验结果")}
        if report {return L("Must report cleanup proof", "回收时须提供核验结果")}
        return witness ? L("Must succeed during cleanup", "回收时须成功调用核验"):nil
    }
    var hasWindowBrief:Bool {!(window_brief ?? "").trimmingCharacters(in:.whitespacesAndNewlines).isEmpty}
    func windowOnly(_ alias:String)->Bool {window_only?.contains(alias)==true}
    func authority(elevated:Bool)->String {
        elevated ? (window_brief ?? L("Window scope brief unavailable; check Host config.", "未获取到本窗口的授权说明，请核对 Host 配置。")) : brief
    }
    struct Policy:Decodable {let minutes,max_minutes:Int}
    var isProduction:Bool {production==true}
    var hasPermits:Bool {
        remember || window_task==true || bindings.contains{$0.trusted==true || $0.window_tool==true}
    }
    var environment: String {
        if inactive_reason != nil {return L("Tool migration needed", "工具待迁移")}
        if production==true { return L("Production (per-run approval)", "生产运维（逐次审批）") }
        if managed { return L("Managed static preview", "受管静态预览") }
        if remote==true { return L("Remote preview", "独立远程预览") }
        return staging==true ? L("Local HTTPS", "本机 HTTPS") : L("Build & check", "检查与构建")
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
            if recovery {return L("Approve cleanup & verification only", "仅批准本次核验与回收")}
            return grant.hasWindowBrief
                ? L("Approve window scope & cleanup", "批准本窗口操作与回收")
                : L("Open window under project scope", "按项目范围开窗并回收")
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
        var title:String {L("Approve this production run", "批准本次生产变更")}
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
            return L("Host has scheduled automatic cleanup. Keep the background worker online or cancel the task before releasing.",
                     "Host 已安排自动回收，暂不可解除本机占用。请保持后台在线等待处理，或在任务页取消对应任务后再决定。")
        case "JOB_ACTIVE":
            return L("A task or approval is still active for this window. Finish or cancel it before releasing.",
                     "该窗口仍有委托或审批未结束，暂不可解除本机占用。请先完成或取消当前任务。")
        case "UNAVAILABLE":
            return L("Unable to verify the local ledger for this window. Refresh and check Host status.",
                     "当前无法核对本窗口的账本记录，暂不可解除本机占用。请刷新并检查后台状态。")
        default:
            return nil
        }
    }
    func matches(_ g:Grant)->Bool {grant==g.id && target==g.target}
    var title:String {
        if AppLanguage.current == .en {
            return ["preparing":"Preparing","ready":"Active","unverified":"Needs verification","working":"Working","closing":"Closing",
             "unknown":"Cleanup unverified","failed":"Cleanup failed"][state] ?? state
        }
        return ["preparing":"准备中","ready":"保留中","unverified":"需重新核验","working":"处理中","closing":"回收中",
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
        case "GRANT_FILE": reason=L("Cannot read grant file; check ownership and permissions", "无法读取授权文件，请核查文件归属及权限")
        case "GRANT_FORMAT": reason=L("Invalid grant record format; check file and version", "授权记录格式异常，请核查记录及版本")
        case "GRANT_POLICY": reason=L("Invalid project, tool, or scope policy; check local config", "项目、工具或操作范围无效，请核对本机配置")
        case "GRANT_CONFLICT": reason=L("Conflicting target name, route, or plan; check duplicates", "授权名称、路由或计划冲突，请检查重复配置")
        default: reason=L("Check local grant configuration", "请检查本机授权配置")
        }
        let label=target=="?" ? L("Unknown target", "未识别的目标") : target
        return L("\(label) is disabled. \(reason).\n\(code)", "\(label) 已停用。\(reason)。\n\(code)")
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
    var host_policy:HostPolicy? = nil
    var grantIssues:[GrantIssue] {grant_issues ?? []}
    var warnings:[TestWindow] {
        windows.filter{["failed","unknown"].contains($0.state) || (!online && $0.expired)}
    }
    var candidates: [Grant] { grants.filter{$0.candidate != nil} }
    var waiting: Int { pending.count + jobs.filter(\.paused).count + warnings.count + candidates.count }
    func changeBlocker(_ g:Grant)->String? {
        if !integrated {return L("App and Host versions do not match. Finish upgrading before replacing a binary.", "App 和 Host 版本不匹配。请完成升级后再更换程序。")}
        if let w=windows.first(where:{$0.target==g.target && !["closed","released_unverified"].contains($0.state)}) {
            let short=String(w.id.prefix(8))
            return L("Window \(short) is still open and needs verified cleanup before replacing binaries.", "窗口 "+short+" 尚未结束，需先核实回收。当前程序和授权保持不变。")
        }
        if jobs.contains(where:{$0.target==g.target && ($0.live || $0.paused || ($0.waitingForCell && $0.host_request != true))}) {
            return L("This target has an active delegation. Wait until it finishes before replacing binaries.", "此目标还有委托在执行或等待答复。委托结束后才可更换程序。")
        }
        return nil
    }
    var active: [Job] { jobs.filter(\.live) }
    var waitingForCell: Bool { jobs.contains(where: \.waitingForCell) }
    var workerSummary: String {
        if !online {return L("Service stopped", "服务已停止")}
        if !active.isEmpty {return L("Running · Busy", "服务运行中 · 忙碌")}
        return waitingForCell ? L("Running · Waiting DSH", "服务运行中 · 等待 DSH") : L("Running · Idle", "服务运行中 · 空闲")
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
    case jobs, approvals, grants, policy, settings
    var title: String {
        switch self {
        case .jobs: return L("Jobs", "任务")
        case .approvals: return L("Approvals", "待处理")
        case .grants: return L("Grants", "项目授权")
        case .policy: return L("Host Policy", "Host 权限")
        case .settings: return L("Settings", "设置")
        }
    }
    var icon: String {
        switch self {
        case .jobs: return "tray.full"
        case .approvals: return "checkmark.shield"
        case .grants: return "key.horizontal"
        case .policy: return "shield.lefthalf.filled"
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
        case "STALE": return L("This request expired, was withdrawn, or was handled elsewhere. Check the latest status.", "请求已过期、已撤销或已由其他窗口处理。请核对最新状态。")
        case "BUSY": return L("Another task or request is still in progress. Handle existing approvals and retry.", "有任务或请求尚未结束。请先处理现有审批，再重试。")
        case "WINDOW_ACTIVE": return L("Ask DSH to close and verify cleanup of this target's window before changing grants or tools.", "请先让 DSH 回收此目标的临时环境，确认回收后再修改项目或工具绑定。")
        case "DUPLICATE": return L("Target name already exists. Choose another name.", "该目标已存在，请使用其他名称。")
        case "INVALID_BINDING": return L("Cannot verify tool or credential source. Check absolute path, variable name, and reference.", "无法验证工具或凭据来源。请核对绝对路径、变量名及引用。")
        case "KEYCHAIN": return L("macOS Keychain operation failed; credential was not saved.", "钥匙串未能完成操作，凭据未保存。")
        case "KEYCHAIN_CLEANUP": return L("Tool removed, but its Keychain item was not deleted. Retry cleanup in Settings.", "工具已移除，但钥匙串条目尚未删除。请在设置中重试。")
        case "OP_FAILED": return L("Could not verify the specified field. Check the reference, op CLI, and 1Password app integration.", "未能验证指定字段。请核对引用、比对文字、op CLI 和 1Password 的 App 集成或授权。")
        case "CLI_NOT_FOUND": return L("Tool not found in system or Homebrew paths. Click Browse to choose it manually.", "在系统和 Homebrew 路径中未找到此工具。可以点「选择」指定路径。")
        case "INVALID": return L("Input does not meet requirements. Check required fields.", "输入不符合要求，请检查必填项。")
        case "UNAVAILABLE": return L("Local operation failed. Check mailbox, service version, and permissions.", "本机操作未完成。请检查信箱、服务版本和权限。")
        case "VERSION_MISMATCH": return L("App and Host versions do not match. Finish upgrading before approving.", "App 与 Host 版本不匹配。请完成升级后再审批。")
        case "BAD_DIGEST": return L("Execution report checksum does not match receipt; display stopped.", "执行报告与回执的校验值不符，已停止显示。")
        case "PENDING_WORK": return L("Delegations are still running or waiting for input. Wait for completion before stopping.", "还有委托正在处理或等待补充，请完成后再停止。")
        case "WORK_CONTROL_UNCONFIRMED": return L("DSH claim, reply, or sign-off is missing its receipt. Inspect the work record before retrying.", "DSH 的认领、回复或签收缺少对应回执。请先核对事项记录，避免重复提交。")
        case "UNEXPECTED_SERVICE": return L("Service path or identity mismatch; background service unchanged.", "服务路径或身份不匹配，未更改后台。")
        case "CLI_CHANGED": return L("Authorized tool binary changed. Verify the executable and project bindings.", "授权工具已变化。请核对可执行文件和项目绑定。")
        case "CANDIDATE_EXISTS": return L("A candidate binary is already staged for this target. Review or discard it in Approvals.", "此目标已有候选程序。请到「待处理」核对或取消更换。")
        case "WINDOW_EXPIRED": return L("This test window has expired. Inspect the cleanup record.", "本次窗口已经到期，请核对回收记录。")
        case "CREDENTIAL_MANAGER","OP_CLI": return L("Unable to run credential manager. Check 1Password and op CLI.", "无法调用凭据管理工具。请检查 1Password 和 op CLI。")
        case "DENIED": return L("Operation exceeds the current grant scope.", "此操作超出当前授权范围。")
        case "EXPLAIN_FAILED": return L("AI summary unavailable. Review the raw request below directly.", "未能生成 AI 解读，请直接核对下方原始请求。")
        case "EXPLAIN_TIMEOUT": return L("AI summary timed out. Retry or review the raw request below.", "AI 解读超时，可点击重试或直接核对下方原始请求。")
        default: return L("Cannot reach local service. Verify Agent Mail Host is installed.", "无法读取本机服务。请确认 Agent Mail 后台已安装。")
        }
    }
}
enum Bridge {
    static let executable=Bundle.main.bundleURL.appendingPathComponent("Contents/Helpers/agent-mail")
    static var signature:String {
        Bundle.main.object(forInfoDictionaryKey:"AgentMailSignature") as? String == "certificate"
            ? L("Certificate-signed", "证书签名") : L("Ad-hoc signed", "本地临时签名")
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
    @Published var language: AppLanguage = AppLanguage.current {
        didSet {
            AppLanguage.current = language
            explanations.removeAll()
            explainErrors.removeAll()
            change?()
        }
    }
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
                if !ok {
                    self.problem=L("System notifications are not allowed yet. Check System Settings > Notifications > Agent Mail. The menu bar still shows pending counts.",
                                   "系统通知尚未获准，请在系统设置中的「通知」查看 Agent Mail。菜单栏仍会显示待处理数。")
                }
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
                        self.notice(L("Agent Mail · Verify cleanup", "Agent Mail · 请核实回收"),
                                    L("Temporary resources may still be running. Open Approvals.", "临时资源可能仍在运行，请查看待处理。"),"approvals")
                    } else if value.pending.contains(where:{$0.kind=="credential" && !self.seen.contains($0.id)}) {
                        self.notice(L("Agent Mail · Check 1Password", "Agent Mail · 请检查 1Password"),
                                    L("Open Approvals to check or unlock the requested item.", "打开待处理，核对需要更新或解锁的条目。"),"approvals")
                    } else if newCandidates.contains(where:{!self.seen.contains($0)}) {
                        self.notice(L("Agent Mail · Binary change pending", "Agent Mail · 更换程序待确认"),
                                    L("Review the candidate binary and grant scope in Approvals.", "请在「待处理」核对新程序与现有授权范围。"),"approvals")
                    } else if !waiting.subtracting(self.seen).isEmpty {
                        self.notice(L("Agent Mail · Approval required", "Agent Mail · 需要你确认"),
                                    L("Open Approvals to review the pending request.", "打开授权中心查看详情。"),"approvals")
                    } else if value.jobs.contains(where:{$0.host_request != true && !self.seen.contains($0.id)}) {
                        self.notice(L("Agent Mail · New delegation", "Agent Mail · 收到委托"),
                                    L("Received a new task from DSH.", "已收到新的 DSH 任务。"),"jobs")
                    } else if self.snapshot.jobs.contains(where:{ j in j.code=="HOST_DELEGATED" && value.jobs.contains(where:{$0.id==j.id && $0.code=="CELL_REPLIED"}) }) {
                        self.notice(L("Agent Mail · DSH replied", "Agent Mail · DSH 已回复"),
                                    L("DSH replied to a Host request.", "Host 发出的委托已收到回复。"),"jobs")
                    } else if self.snapshot.active.contains(where:{ j in value.jobs.contains(where:{$0.id==j.id && !$0.live && !$0.paused}) }) {
                        self.notice(L("Agent Mail · Job updated", "Agent Mail · 任务已更新"),
                                    L("Review execution evidence and cleanup status.", "请查看执行证据和回收状态。"),"jobs")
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
            case .failure(let e): self.detail=nil; self.problem=L("Could not verify this job's execution record. ", "未能核实此任务的执行记录。")+e.localizedDescription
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
        let lang=language.rawValue
        explaining.insert(nonce)
        explainErrors.removeValue(forKey:nonce)
        var req:[String:Any]=["action":"explain_request","id":r.id,"nonce":nonce,"language":lang]
        if refresh {req["refresh"]=true}
        Bridge.send(req) { (res:Result<RequestExplanation,Error>) in
            self.explaining.remove(nonce)
            guard self.snapshot.pending.contains(where:{$0.nonce==nonce}), self.language.rawValue==lang else {return}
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
