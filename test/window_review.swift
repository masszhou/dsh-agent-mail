// From the repository root on macOS, compile with
// scratch=$(mktemp -d)
// xcrun swiftc -parse-as-library macos/{Model,Views,Review,Grants,Codex}.swift test/window_review.swift -o "$scratch/window-review"
// Run "$scratch/window-review". The optional --synthetic-snapshot approve|deny|release|custody
// mode reads one fixture snapshot from stdin and writes one reply to stdout.
// Nothing is sent to the Host and the actual App is never opened.
import AppKit
import SwiftUI

// Exercise the real SwiftUI Button callbacks in a detached hosting view.
// Intercept the style, never a user's window or accessibility session.
private final class Buttons {
    var approve:(()->Void)?
    var deny:(()->Void)?
    var cancel:(()->Void)?
    func record(_ button:PrimitiveButtonStyleConfiguration) {
        if button.role == .destructive {deny=button.trigger}
        else if button.role == .cancel {cancel=button.trigger}
        else {approve=button.trigger}
    }
}
private struct ProbeStyle:PrimitiveButtonStyle {
    let buttons:Buttons
    func makeBody(configuration:Configuration)->some View {
        buttons.record(configuration)
        return configuration.label.padding(1)
    }
}

@main
private struct WindowReviewTests {
    typealias Object=[String:Any]

    static func decode<T:Decodable>(_ json:Object) throws -> T {
        try JSONDecoder().decode(T.self,from:JSONSerialization.data(withJSONObject:json))
    }

    @MainActor static func press(_ r:Request,_ g:Grant?,approvalAvailable:Bool,deny:Bool=false,
                                 snapshot:Snapshot?=nil) throws -> Object {
        let model=Model()
        model.snapshot=snapshot ?? Snapshot(online:true,integrated:true,cleanup:nil,codex:nil,version:"test",
                                            jobs:[],grants:g.map {[$0]} ?? [],pending:[r],windows:[])
        let review=ReviewCard(model:model,r:r).review
        if case .ordinary=review {fatalError("Window approval fell through to ordinary actions")}
        let buttons=Buttons()
        var replies=[Object]()
        let card=WindowConsent(r:r,review:review){replies.append($0)}.buttonStyle(ProbeStyle(buttons:buttons))
        let view=NSHostingView(rootView:card.frame(width:710))
        view.frame=NSRect(origin:.zero,size:view.fittingSize)
        view.layoutSubtreeIfNeeded()
        precondition(view.window==nil && replies.isEmpty)
        precondition(buttons.deny != nil && (buttons.approve != nil)==approvalAvailable)
        let action=deny ? buttons.deny:buttons.approve
        action?()
        precondition(replies.count==1)
        let data=try JSONSerialization.data(withJSONObject:replies[0])
        return try JSONSerialization.jsonObject(with:data) as! Object
    }

    @MainActor static func release(_ w:TestWindow,cancel:Bool=false,change:TestWindow?=nil)->[Object] {
        let buttons=Buttons()
        var sent=[Object]()
        func card(_ window:TestWindow)->some View {
            WindowRelease(w:window){sent.append($0)}.buttonStyle(ProbeStyle(buttons:buttons)).frame(width:680)
        }
        let view=NSHostingView(rootView:card(w))
        func render() {
            view.frame=NSRect(origin:.zero,size:view.fittingSize)
            view.layoutSubtreeIfNeeded()
            RunLoop.current.run(until:Date().addingTimeInterval(0.02))
            view.layoutSubtreeIfNeeded()
            precondition(view.window==nil)
        }
        render()
        precondition(buttons.approve != nil && buttons.deny==nil)
        buttons.approve?()
        render()
        precondition(sent.isEmpty && buttons.cancel != nil && buttons.deny != nil)
        if let change {
            buttons.deny=nil
            buttons.approve=nil
            view.rootView=card(change)
            render()
            precondition(buttons.deny==nil && buttons.approve != nil)
        } else if cancel {
            buttons.cancel?()
        } else {
            buttons.deny?()
        }
        return sent
    }

    @MainActor static func syntheticSnapshot() {
        do {
            let args=CommandLine.arguments
            let toolActions=["new-tool","keep-tool","blocked-tool"]
            guard args.count==3,args[1]=="--synthetic-snapshot",(["approve","deny","release","custody"]+toolActions).contains(args[2]) else {
                throw CocoaError(.fileReadUnsupportedScheme)
            }
            let data=FileHandle.standardInput.readDataToEndOfFile()
            let snapshot=try JSONDecoder().decode(Snapshot.self,from:data)
            if toolActions.contains(args[2]) {
                guard snapshot.waiting>0,snapshot.candidates.count==1,let g=snapshot.candidates.first,
                      let candidate=g.candidate,let current=g.bindings.first(where:{$0.alias==candidate.alias}) else {
                    throw CocoaError(.fileReadCorruptFile)
                }
                let buttons=Buttons()
                var replies=[Object]()
                let changes=ToolChangeCard(g:g,current:current,candidate:candidate,blocked:snapshot.changeBlocker(g)){replies.append($0)}
                    .buttonStyle(ProbeStyle(buttons:buttons)).frame(width:700)
                let view=NSHostingView(rootView:changes)
                view.frame=NSRect(origin:.zero,size:view.fittingSize)
                view.layoutSubtreeIfNeeded()
                guard replies.isEmpty,view.window==nil,buttons.cancel != nil else {throw CocoaError(.fileReadCorruptFile)}
                if args[2]=="blocked-tool" {
                    guard buttons.approve==nil,snapshot.changeBlocker(g) != nil else {throw CocoaError(.fileReadCorruptFile)}
                    FileHandle.standardOutput.write(try JSONSerialization.data(withJSONObject:["blocked":true]))
                    return
                }
                guard let approve=buttons.approve else {throw CocoaError(.fileReadCorruptFile)}
                if args[2]=="new-tool" {approve()} else {buttons.cancel?()}
                guard replies.count==1 else {throw CocoaError(.fileReadCorruptFile)}
                FileHandle.standardOutput.write(try JSONSerialization.data(withJSONObject:replies[0],options:.sortedKeys))
                return
            }
            if args[2]=="custody" {
                guard snapshot.jobs.count==1,let job=snapshot.jobs.first else {
                    throw CocoaError(.fileReadCorruptFile)
                }
                let result:Object=["waiting":snapshot.waitingForCell, "caption":job.caption,
                    "epoch":job.work?.epoch ?? 0, "claimed":job.work?.claimed ?? false, "cache":job.detailRevision]
                FileHandle.standardOutput.write(try JSONSerialization.data(withJSONObject:result,options:.sortedKeys))
                return
            }
            if args[2]=="release" {
                let eligible=snapshot.warnings.filter{$0.releaseRequest != nil}
                guard eligible.count==1,let w=eligible.first,let result=release(w).first else {
                    throw CocoaError(.fileReadCorruptFile)
                }
                FileHandle.standardOutput.write(try JSONSerialization.data(withJSONObject:result,options:.sortedKeys))
                return
            }
            guard snapshot.pending.count==1,let r=snapshot.pending.first,
                  let g=snapshot.grants.first(where:{$0.target==r.target && $0.id==r.grant}) else {throw CocoaError(.fileReadCorruptFile)}
            switch WindowReview(r,grant:g) {
            case .required, .production: break
            default: throw CocoaError(.fileReadCorruptFile)
            }
            let result=try press(r,g,approvalAvailable:true,deny:args[2]=="deny",snapshot:snapshot)
            FileHandle.standardOutput.write(try JSONSerialization.data(withJSONObject:result,options:.sortedKeys))
        } catch {
            FileHandle.standardError.write(Data("Expected one synthetic snapshot and approve|deny|release|custody.\n".utf8))
            exit(2)
        }
    }

    @MainActor static func main() throws {
        _=NSApplication.shared
        if CommandLine.arguments.count>1 {syntheticSnapshot();return}
        let tools=["deploy","data"]
        let bindings=tools.map {["alias":$0,"source":"login","reference":"","variable":"","executable":"/sample/"+$0]}
        let grant:Object=["project":"sample","target":"sample-test","id":"grant","runtime":"host-cli",
                          "brief":"Read only","scope":"deliver","domain":"sample.invalid","review":"ask",
                          "managed":false,"remember":false,"window":["minutes":60,"max_minutes":120],
                          "bindings":bindings,"window_brief":"Prepare, verify and reclaim the temporary environment.",
                          "window_only":["data"],"window_tools":["data","deploy"]]
        let initial:Object=["action":"open","id":"job","minutes":60,"max_minutes":120]
        let request:Object=["id":"review","nonce":"nonce","job":"job","target":"sample-test","grant":"grant",
                            "kind":"task","title":"Review","body":"Synthetic request","alias":"",
                            "expires":"2099-01-01T00:00:00Z","choices":["deny","window"],"allow_tools":true,
                            "scope_review":"open","required_tools":tools,"window":initial]
        func changed(_ object:Object,_ overrides:Object)->Object {object.merging(overrides){_,new in new}}
        let failed:Object=["id":"old","latest":"last","target":"sample-test","grant":"grant",
                           "revision":"commit","state":"failed","was_ready":true,"releasable":"review-1"]
        let stalled:TestWindow=try decode(failed)
        let decisions=release(stalled)
        let expectedRelease:Object=["action":"release_unverified","id":"old","latest":"last","target":"sample-test",
                                    "grant":"grant","revision":"commit","review":"review-1","confirm":true]
        precondition(decisions.count==1 && NSDictionary(dictionary:decisions[0]).isEqual(to:expectedRelease))
        precondition(release(stalled,cancel:true).isEmpty)
        let newer:TestWindow=try decode(changed(failed,["releasable":"review-2"]))
        precondition(release(stalled,change:newer).isEmpty)
        let unknownStalled:TestWindow=try decode(changed(failed,["state":"unknown"]))
        let unknownDecisions=release(unknownStalled)
        precondition(unknownDecisions.count==1 && NSDictionary(dictionary:unknownDecisions[0]).isEqual(to:expectedRelease))
        let blockedScheduled:TestWindow=try decode(changed(failed,["state":"unknown","releasable":NSNull(),"release_blocker":"CLEANUP_SCHEDULED"]))
        precondition(blockedScheduled.releaseRequest==nil && blockedScheduled.releaseBlockerText != nil)
        for invalid:Object in [["state":"ready"],["state":"preparing"],["state":"working"],["state":"closing"],
                               ["state":"unverified"],["state":"closed"],["state":"released_unverified"],
                               ["releasable":NSNull()],["releasable":""],["grant":NSNull()],["revision":NSNull()]] {
            let unavailable:TestWindow=try decode(changed(failed,invalid))
            precondition(unavailable.releaseRequest==nil)
        }
        let historical:Detail=try decode(["id":"last","released_unverified":true,"events":[],"steps":[],"context":[],"deployment":[]])
        precondition(historical.released_unverified==true)
        let g:Grant=try decode(grant)
        let r:Request=try decode(request)
        let expected:Object=["id":"review","nonce":"nonce","action":"answer","choice":"window",
                             "activate_window":true,"confirm":true,"tools":tools]
        let rejected:Object=["id":"review","nonce":"nonce","action":"answer","choice":"deny"]
        let approved=try press(r,g,approvalAvailable:true)
        let denied=try press(r,g,approvalAvailable:true,deny:true)
        precondition(NSDictionary(dictionary:approved).isEqual(to:expected))
        precondition(NSDictionary(dictionary:denied).isEqual(to:rejected))
        let close=changed(initial,["id":"previous","action":"close"])
        let recovery=changed(request,["scope_review":"recovery","window":close])
        let cleanup:Request=try decode(recovery)
        let cleanupApproval=try press(cleanup,g,approvalAvailable:true)
        precondition(NSDictionary(dictionary:cleanupApproval).isEqual(to:expected))
        let digest=String(repeating:"a",count:64)
        let pin:Object=["digest":digest,"note":"Read-only verifier","readers":["data":"/example/reader"]]
        let pinned:Request=try decode(changed(recovery,["recovery_review":pin]))
        let pinnedReply=try press(pinned,g,approvalAvailable:true)
        precondition(NSDictionary(dictionary:pinnedReply).isEqual(to:changed(expected,["recovery_digest":digest])))
        let refused=try press(pinned,g,approvalAvailable:true,deny:true)
        precondition(NSDictionary(dictionary:refused).isEqual(to:rejected))
        _=try press(decode(changed(request,["recovery_review":pin])),g,approvalAvailable:false,deny:true)
        for bad:Object in [["digest":"wrong"],["readers":["unknown":"/example/reader"]],
                           ["note":""],["readers":["data":"relative"]]] {
            let invalid:Request=try decode(changed(recovery,["recovery_review":changed(pin,bad)]))
            _=try press(invalid,g,approvalAvailable:false,deny:true)
        }

        let inherited:Grant=try decode(grant.filter{$0.key != "window_tools"})
        let automaticallySelected=try press(decode(changed(request,["required_tools":["data"]])),inherited,approvalAvailable:true)
        precondition(automaticallySelected["tools"] as? [String]==["data"])
        let empty:Grant=try decode(changed(grant,["window_tools":[]]))
        let noTools=try press(decode(changed(request,["required_tools":[]])),empty,approvalAvailable:true)
        precondition(NSDictionary(dictionary:noTools).isEqual(to:expected.filter{$0.key != "tools"}))

        for packet in [request,recovery] {
            for change:Object in [["scope_review":NSNull()],["allow_tools":NSNull()],["required_tools":NSNull()],
                                  ["scope_review":"other"],["allow_tools":false],["required_tools":["data"]],
                                  ["required_tools":["deploy","deploy"]],["required_tools":["data","unknown"]],
                                  ["choices":["deny","task","window"]],["window":NSNull()]] {
                let invalid:Request=try decode(changed(packet,change))
                let result=try press(invalid,g,approvalAvailable:false,deny:true)
                precondition(NSDictionary(dictionary:result).isEqual(to:rejected))
            }
        }
        let legacy=changed(request.filter{!["required_tools","scope_review"].contains($0.key)},
                           ["choices":["deny","task","window"]])
        _=try press(decode(legacy),g,approvalAvailable:false,deny:true)
        _=try press(r,nil,approvalAvailable:false,deny:true)
        _=try press(r,decode(changed(grant,["bindings":[]])),approvalAvailable:false,deny:true)
        _=try press(decode(changed(request,["window":close])),g,approvalAvailable:false,deny:true)
        _=try press(decode(changed(recovery,["window":changed(close,["id":"job"])])),g,approvalAvailable:false,deny:true)
        let ordinary:Grant=try decode(grant.filter{!["window_brief","window_tools","window_only"].contains($0.key)})
        let legacyTask:Request=try decode(legacy)
        let projectWindow=try press(legacyTask,ordinary,approvalAvailable:true)
        precondition(NSDictionary(dictionary:projectWindow).isEqual(to:changed(rejected,["choice":"window"])))
        let normal=legacy.filter{$0.key != "allow_tools"}
        let regular:Request=try decode(normal.filter{$0.key != "window"})
        let followup:Request=try decode(changed(normal,["window":close]))
        let tool:Request=try decode(changed(normal,["kind":"tool","alias":"data","choices":["deny","once","window"]]))
        guard case .ordinary=WindowReview(regular,grant:g),
              case .ordinary=WindowReview(followup,grant:g),
              case .ordinary=WindowReview(tool,grant:g) else {fatalError("Unexpected scope prompt")}

        var settings=WindowAuthorityDraft(brief:inherited.window_brief!,only:["data"])
        var payload=Object()
        settings.writeChanges(to:&payload,for:inherited)
        precondition(payload.isEmpty && settings.bundled==["data"])
        settings.tools=[]
        settings.writeChanges(to:&payload,for:inherited)
        precondition(payload["window_tools"] as? [String]==[])
        settings.tools=nil
        settings.writeChanges(to:&payload,for:g)
        precondition(payload["window_tools"] is NSNull)
        let evidence:Grant=try decode(changed(grant,["window_checks":["data"],"window_witnesses":["deploy"]]))
        precondition(settings.problem(for:evidence,enabled:true) != nil)
        settings.tools=Set(tools)
        precondition(settings.problem(for:evidence,enabled:true)==nil)
        _=try press(r,evidence,approvalAvailable:true)
        _=try press(r,decode(changed(grant,["window_checks":["missing"]])),approvalAvailable:false,deny:true)
        _=try press(r,decode(changed(grant,["window_witnesses":["missing"]])),approvalAvailable:false,deny:true)

        // Controlled production review card: indivisible approval, denial and malformed rejection.
        let prodGrantObj:Object=["project":"sample","target":"sample-prod","id":"prod-grant","runtime":"host-cli",
                                 "brief":"Controlled production backup, migration, deploy and rollback.",
                                 "scope":"deliver","domain":"","review":"ask","managed":false,"remember":false,
                                 "production":true,"bindings":bindings]
        let prodReqObj:Object=["id":"prod-review","nonce":"prod-nonce","job":"prod-job","target":"sample-prod",
                               "grant":"prod-grant","kind":"task","title":"审阅生产变更委托","body":"Deploy exact commit",
                               "alias":"","expires":"2099-01-01T00:00:00Z","choices":["deny","task"],
                               "allow_tools":true,"scope_review":"production","required_tools":tools]
        let pg:Grant=try decode(prodGrantObj)
        let pr:Request=try decode(prodReqObj)
        let prodExpected:Object=["id":"prod-review","nonce":"prod-nonce","action":"answer","choice":"task",
                                 "authorize_production":true,"confirm":true,"tools":tools]
        let prodRejected:Object=["id":"prod-review","nonce":"prod-nonce","action":"answer","choice":"deny"]
        let prodApproved=try press(pr,pg,approvalAvailable:true)
        let prodDenied=try press(pr,pg,approvalAvailable:true,deny:true)
        precondition(NSDictionary(dictionary:prodApproved).isEqual(to:prodExpected))
        precondition(NSDictionary(dictionary:prodDenied).isEqual(to:prodRejected))
        for badProd:Object in [["choices":["deny","task","project"]],["allow_tools":false],
                               ["required_tools":["deploy"]],["scope_review":NSNull()],["window":initial]] {
            let invalidProd:Request=try decode(changed(prodReqObj,badProd))
            let res=try press(invalidProd,pg,approvalAvailable:false,deny:true)
            precondition(NSDictionary(dictionary:res).isEqual(to:prodRejected))
        }
        let nonProd:Grant=try decode(changed(prodGrantObj,["production":false]))
        _=try press(pr,nonProd,approvalAvailable:false,deny:true)

        // Step command summary, i18n default English, Job.displayTitle, and RequestExplanation decoding.
        UserDefaults.standard.removeObject(forKey: "uiLanguage")
        precondition(AppLanguage.current == .en)
        let wrappedStep:Step=try decode(["action":"run","program":"/bin/zsh -lc 'set -euo pipefail\numask 077\n# comment\ndeploy-cli versions list --json'","output":"ok","exit":0,"digest":"0"])
        precondition(wrappedStep.summary=="deploy-cli versions list --json")
        let hiddenStep:Step=try decode(["action":"run","program":"","output":"","exit":0,"digest":"0"])
        precondition(hiddenStep.summary=="Command hidden")
        AppLanguage.current = .zh
        precondition(hiddenStep.summary=="命令正文未公开")
        AppLanguage.current = .en
        let sampleJob:Job=try decode(["id":"11111111-1111-4111-8111-111111111111","goal":"Timeline: tree=tree-0001; tasks=deploy. Only after this Host App approval, Back up DB and deploy v2.0.","project":"demo","target":"demo-prod","state":"completed","code":"AGENT_DELIVERED","updated":"2026-01-01T00:00:00Z","started":"2026-01-01T00:00:00Z","summary":"ok","revision":"0","trace":"","steps":1,"errors":0,"seq":1,"report":true,"delivery":true])
        precondition(sampleJob.displayTitle=="Back up DB and deploy v2.0.")
        let explanation:RequestExplanation=try decode(["decision":"Run a read-only check on demo.","actions":["Check live status (read-only)"],"impact":"Read-only — zero changes.","watch_out":"No special warnings.","model":"fast-model","effort":"low","cached":true])
        precondition(explanation.decision=="Run a read-only check on demo." && explanation.actions.count==1 && explanation.cached==true)
        let runningStep:Step=try decode(["action":"run","status":"running","program":"deploy-cli status","output":"","exit":-1,"digest":"0","started_at":"2026-01-01T00:00:00Z"])
        precondition(runningStep.isRunning && runningStep.summary=="deploy-cli status")
        print("Window review passed: opening, recovery, production, denial, presets, unverified release, cancel and stale evidence.")
    }
}
