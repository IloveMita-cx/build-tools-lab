import SwiftUI

@main
struct OverFieldHostApp: App {
    @StateObject private var host = ServerHost()

    var body: some Scene {
        WindowGroup {
            VStack(alignment: .leading, spacing: 14) {
                Text("OverField Host").font(.title2).bold()
                Text(host.status).font(.subheadline).foregroundColor(.secondary)

                HStack(spacing: 12) {
                    Button("Start server") { host.start() }
                        .buttonStyle(.borderedProminent)
                    Button("Stop") { host.stop() }
                        .buttonStyle(.bordered)
                }

                Text("server: 127.0.0.1:11001   dispatch: 127.0.0.1:18881")
                    .font(.footnote)
                    .foregroundColor(.secondary)

                Text("point the game's Data/Raw/Config.txt at 127.0.0.1 (UseLocalServer = TRUE)")
                    .font(.footnote)
                    .foregroundColor(.secondary)

                ScrollView {
                    Text(host.log)
                        .font(.system(.caption, design: .monospaced))
                        .frame(maxWidth: .infinity, alignment: .leading)
                }
                .background(Color(.secondarySystemBackground))
            }
            .padding()
        }
    }
}
