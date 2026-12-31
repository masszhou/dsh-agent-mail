import AppKit
import SwiftUI
import UserNotifications

struct Tray: View {
    @ObservedObject var model:Model
    var body:some View {
        let _ = model.language
        VStack(alignment:.leading,spacing:13){
            HStack{
                Mark(size:29)
                Text("Agent Mail").font(.title3.bold())
                Spacer()
                Badge(title:!model.health.isEmpty ? L("Offline", "无法连接") : model.snapshot.online ? L("Running", "运行中"):L("Stopped", "离线"),
                      color:model.snapshot.online && model.health.isEmpty ? .sea:.amber)
            }
            Divider()
            HStack{
                Label(L("\(model.snapshot.waiting) Pending", "\(model.snapshot.waiting) 待处理"),systemImage:"checkmark.shield")
                Spacer()
                if model.snapshot.executing==0 && model.snapshot.waitingForCell {
                    Text(L("Waiting DSH", "等待 DSH"))
                } else {
                    Text(L("\(model.snapshot.executing) Running", "\(model.snapshot.executing) 执行中"))
                }
            }.font(.headline)
            if model.snapshot.waiting>0 {
                Button {model.navigate(.approvals)} label: {Text(L("Review Requests", "审阅请求")).frame(maxWidth:.infinity)}
                    .buttonStyle(.borderedProminent).controlSize(.large).tint(.sea)
            }
            ForEach(model.snapshot.jobs.prefix(3)){ j in
                Button {
                    model.search="";model.select(j.id);model.navigate(.jobs)
                } label: {
                    HStack{
                        VStack(alignment:.leading,spacing:2) {
                            Text(verbatim:j.displayTitle).fontWeight(.medium).lineLimit(1)
                            Text(verbatim:j.name+" · "+clockText(j.started)).font(.caption).foregroundStyle(.secondary).lineLimit(1)
                        }
                        Spacer()
                        Badge(title:j.caption,color:j.color)
                    }.contentShape(Rectangle())
                }.buttonStyle(.plain)
            }
            Divider()
            HStack {
                Button(L("Open Console", "打开工作台")){model.navigate(model.snapshot.waiting>0 ? .approvals:.jobs)}
                Spacer()
                Button{model.navigate(.settings)}label:{Image(systemName:"gearshape")}.help(L("Settings", "设置"))
                Button(L("Quit", "退出")){NSApp.terminate(nil)}
            }
        }.padding(16).frame(width:330)
    }
}

@main
struct AgentMail {
    static func main() {
        let app=NSApplication.shared
        let delegate=Delegate()
        app.delegate=delegate
        app.setActivationPolicy(.accessory)
        app.run()
        withExtendedLifetime(delegate){}
    }
}
final class Delegate:NSObject,NSApplicationDelegate,UNUserNotificationCenterDelegate {
    private let model=Model()
    private var item:NSStatusItem!
    private let pop=NSPopover()
    private var window:NSWindow!
    private var timer:Timer?
    func applicationDidFinishLaunching(_ notification:Notification) {
        let menu=NSMenu()
        let edit=NSMenu(title:"Edit")
        for (n,a,k) in [("Copy","copy:","c"),("Paste","paste:","v"),("Cut","cut:","x"),("Select All","selectAll:","a"),("Undo","undo:","z")] {
            edit.addItem(withTitle:n, action:NSSelectorFromString(a),keyEquivalent:k)
        }
        let app=NSMenu(title:"Agent Mail")
        app.addItem(withTitle:"Close",action:#selector(NSWindow.performClose(_:)),keyEquivalent:"w")
        app.addItem(withTitle:"Quit Agent Mail",action:#selector(NSApplication.terminate(_:)),keyEquivalent:"q")
        for m in [app,edit] {let p=NSMenuItem();p.submenu=m;menu.addItem(p)}
        NSApp.mainMenu=menu
        item=NSStatusBar.system.statusItem(withLength:NSStatusItem.variableLength)
        item.button?.action = #selector(toggle)
        item.button?.target=self
        item.button?.imagePosition = .imageLeading
        pop.behavior = .transient
        pop.contentViewController=NSHostingController(rootView:Tray(model:model))
        let view=NSHostingController(rootView:ShellView(model:model))
        window=NSWindow(contentViewController:view)
        window.title="Agent Mail"
        window.isReleasedWhenClosed=false
        window.styleMask=[.titled,.resizable,.closable,.miniaturizable]
        window.setContentSize(NSSize(width:1120,height:713))
        window.center()
        window.setFrameAutosaveName("AgentMailWindow")
        model.change={ [weak self] in self?.updateStatus() }
        model.present={ [weak self] in self?.show() }
        updateStatus()
        #if !TESTING
        UNUserNotificationCenter.current().delegate=self
        model.notificationsStatus()
        #endif
        model.refresh()
        timer=Timer.scheduledTimer(withTimeInterval:2.5,repeats:true){ [weak self] _ in self?.model.refresh() }
        timer?.tolerance=0.4
        if !CommandLine.arguments.contains("--background") {
            if CommandLine.arguments.contains("--settings") {model.page = .settings}
            if CommandLine.arguments.contains("--approvals") {model.page = .approvals}
            show()
        }
        #if TESTING
        startTests()
        #endif
    }
    func updateStatus() {
        let waiting=model.snapshot.waiting
        let name=waiting>0 ? "envelope.badge.shield.half.filled" : model.snapshot.online ? "paperplane.fill":"paperplane"
        item.button?.image=NSImage(systemSymbolName:name,accessibilityDescription:"Agent Mail") ?? NSImage(systemSymbolName:"envelope.badge",accessibilityDescription:"Agent Mail")
        item.button?.title=waiting>0 ? " \(waiting)" : ""
        item.button?.toolTip=L("Agent Mail · \(waiting) pending", "Agent Mail · \(waiting) 待处理")
    }
    func show(){
        pop.close()
        NSApp.activate(ignoringOtherApps:true)
        window.makeKeyAndOrderFront(nil)
        model.refresh()
    }
    @objc func toggle() {
        if pop.isShown {pop.close();return}
        model.refresh()
        if let btn=item.button {pop.show(relativeTo:btn.bounds,of:btn,preferredEdge:.minY)}
    }
    func applicationShouldHandleReopen(_ sender:NSApplication,hasVisibleWindows flag:Bool)->Bool {show();return true}
    func applicationDidBecomeActive(_ notification:Notification) {
        #if !TESTING
        model.notificationsStatus()
        #endif
    }
    func userNotificationCenter(_ center:UNUserNotificationCenter,willPresent notification:UNNotification,
        withCompletionHandler completionHandler:@escaping (UNNotificationPresentationOptions)->Void) {
        completionHandler([.banner,.list])
    }
    func userNotificationCenter(_ center:UNUserNotificationCenter,didReceive response:UNNotificationResponse,
        withCompletionHandler completionHandler:@escaping ()->Void) {
        let page:Page=(response.notification.request.content.userInfo["route"] as? String)=="approvals" ? .approvals:.jobs
        DispatchQueue.main.async {self.model.navigate(page);completionHandler()}
    }
    #if TESTING
    func startTests(){
        guard let folder=ProcessInfo.processInfo.environment["AM_CAPTURE"] else {return}
        let screens:[Page]=[.jobs,.grants,.approvals,.settings]
        for (i,p) in screens.enumerated() {
            DispatchQueue.main.asyncAfter(deadline:.now()+Double(i)+1.4) {
                self.model.page=p
                DispatchQueue.main.asyncAfter(deadline:.now()+0.40) {
                    if let v=self.window.contentView,let rep=v.bitmapImageRepForCachingDisplay(in:v.bounds) {
                        v.cacheDisplay(in:v.bounds,to:rep)
                        try? rep.representation(using:.png,properties:[:])?.write(to:URL(fileURLWithPath:folder+"/page-\(i).png"))
                    }
                    if i==screens.count-1 {NSApp.terminate(nil)}
                }
            }
        }
    }
    #endif
}
