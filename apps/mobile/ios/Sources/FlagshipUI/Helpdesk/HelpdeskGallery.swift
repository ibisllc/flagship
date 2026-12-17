#if DEBUG
import SwiftUI

/// Shows one helpdesk screen on its own, from the mock desk, for screenshots and review:
/// launch the app with `-helpdesk-screen <name> [-helpdesk-dark]`.
public struct HelpdeskGallery: View {
    public static let names = ["home", "home-off", "incoming", "call-script", "call-slides", "call-form", "call-notes", "editor", "slide-edit", "preview", "admin-calls", "admin-hours"]
    let name: String
    @State private var desk = HelpdeskDesk(source: MockHelpdeskSource())

    public init(name: String) { self.name = name }

    public static var requested: String? {
        let a = CommandLine.arguments
        guard let i = a.firstIndex(of: "-helpdesk-screen"), a.indices.contains(i + 1) else { return nil }
        return a[i + 1]
    }

    public var body: some View {
        Group {
            switch name {
            case "home-off": DeskHomeView(desk: offDesk)
            case "incoming": IncomingCallView(org: "Mboa Mobile", caller: MockHelpdeskSource.incomingCaller)
            case "call-script": OperatorCallView(deck: MockHelpdeskSource.sampleDeck, caller: operatorCaller, tab: .script, shown: 0, stepIndex: 2)
            case "call-slides": OperatorCallView(deck: MockHelpdeskSource.sampleDeck, caller: operatorCaller, tab: .slides, preview: 1, shown: 0, videoOn: true)
            case "call-form": OperatorCallView(deck: MockHelpdeskSource.sampleDeck, caller: operatorCaller, tab: .form, preview: 3, shown: 3,
                                               fields: ["f1": .typedByPerson("Nadine Tabi"), "f3": .sentByCaller("Family")])
            case "call-notes": OperatorCallView(deck: MockHelpdeskSource.sampleDeck, caller: operatorCaller, tab: .notes, outcome: 1, callBackWhen: 1,
                                                note: "Wants the Family plan. Phone ends in 56.", saved: true)
            case "editor": DeskEditorView(desk: desk)
            case "slide-edit": DeskEditorView(desk: desk, startAt: ["s4"])
            case "preview": DeskEditorView(desk: desk, preview: true)
            case "admin-calls": DeskAdminView(desk: desk)
            case "admin-hours": DeskAdminView(desk: desk, tab: .hours)
            default: DeskHomeView(desk: desk)
            }
        }
        .task { await desk.load() }
        .preferredColorScheme(CommandLine.arguments.contains("-helpdesk-dark") ? .dark : nil)
    }

    private var offDesk: HelpdeskDesk {
        let d = HelpdeskDesk(source: MockHelpdeskSource(clockedIn: false))
        Task { await d.load() }
        return d
    }

    private var operatorCaller: HelpdeskCaller {
        HelpdeskCaller(name: "Nadine Tabi", place: "Douala", topic: "A new SIM card", waitedSeconds: 42, wantsVideo: true)
    }
}
#endif
