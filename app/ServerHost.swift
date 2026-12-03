import Foundation
import AVFoundation

/// Runs the OverField python server inside the app process.
/// The python runtime comes from Python-Apple-support (Python.xcframework),
/// the server payload (out/game_server + out/config_json) ships as server.tar.gz.
final class ServerHost: ObservableObject {

    @Published var status: String = "idle"
    @Published var log: String = ""

    private var running = false
    private var audioPlayer: AVAudioPlayer?
    private var thread: Thread?

    // keep the app alive in background: iOS suspends anything that is not playing
    // audio, and the game needs this process to answer on loopback
    private func startKeepAlive() {
        do {
            let session = AVAudioSession.sharedInstance()
            try session.setCategory(.playback, mode: .default, options: [.mixWithOthers])
            try session.setActive(true)

            // 1 second of silence as a wav, generated once
            let rate = 8000
            var samples = Data()
            for _ in 0..<rate { samples.append(contentsOf: [0x00, 0x00]) }
            let dataLen = UInt32(samples.count)
            var wav = Data()
            wav.append(contentsOf: Array("RIFF".utf8))
            wav.append(contentsOf: withUnsafeBytes(of: (36 + dataLen).littleEndian) { Array($0) })
            wav.append(contentsOf: Array("WAVEfmt ".utf8))
            wav.append(contentsOf: withUnsafeBytes(of: UInt32(16).littleEndian) { Array($0) })
            wav.append(contentsOf: withUnsafeBytes(of: UInt16(1).littleEndian) { Array($0) })
            wav.append(contentsOf: withUnsafeBytes(of: UInt16(1).littleEndian) { Array($0) })
            wav.append(contentsOf: withUnsafeBytes(of: UInt32(rate).littleEndian) { Array($0) })
            wav.append(contentsOf: withUnsafeBytes(of: UInt32(rate * 2).littleEndian) { Array($0) })
            wav.append(contentsOf: withUnsafeBytes(of: UInt16(2).littleEndian) { Array($0) })
            wav.append(contentsOf: withUnsafeBytes(of: UInt16(16).littleEndian) { Array($0) })
            wav.append(contentsOf: Array("data".utf8))
            wav.append(contentsOf: withUnsafeBytes(of: dataLen.littleEndian) { Array($0) })
            wav.append(samples)

            audioPlayer = try AVAudioPlayer(data: wav)
            audioPlayer?.numberOfLoops = -1
            audioPlayer?.volume = 0.0
            audioPlayer?.play()
            append("keep-alive audio started")
        } catch {
            append("keep-alive audio failed: \(error.localizedDescription)")
        }
    }

    private func append(_ line: String) {
        DispatchQueue.main.async {
            self.log += line + "\n"
            if self.log.count > 8000 { self.log = String(self.log.suffix(6000)) }
        }
    }

    private func workDir() -> URL {
        let docs = FileManager.default.urls(for: .documentDirectory, in: .userDomainMask)[0]
        return docs.appendingPathComponent("server", isDirectory: true)
    }

    /// unpack the bundled payload once
    private func preparePayload() throws -> URL {
        let dir = workDir()
        let marker = dir.appendingPathComponent("out/game_server/server.py")
        if FileManager.default.fileExists(atPath: marker.path) { return dir }

        guard let tar = bundleFile("server.tar.gz") else {
            throw NSError(domain: "host", code: 1,
                          userInfo: [NSLocalizedDescriptionKey: "server.tar.gz missing from bundle"])
        }
        try? FileManager.default.createDirectory(at: dir, withIntermediateDirectories: true)

        // start python first, then extract with python's tarfile (no libarchive on iOS)
        try bootPython(home: pythonHome())
        let script = """
        import tarfile, os
        d = \(quoted(dir.path))
        with tarfile.open(\(quoted(tar.path)), 'r:gz') as t:
            t.extractall(d)
        print('payload extracted to', d)
        """
        runPython(script)
        guard FileManager.default.fileExists(atPath: marker.path) else {
            throw NSError(domain: "host", code: 2,
                          userInfo: [NSLocalizedDescriptionKey: "extract failed, see log"])
        }
        return dir
    }

    private func quoted(_ s: String) -> String {
        return "\"" + s.replacingOccurrences(of: "\\", with: "\\\\")
                      .replacingOccurrences(of: "\"", with: "\\\"") + "\""
    }

    private func bundleFile(_ name: String) -> URL? {
        if let u = Bundle.main.url(forResource: name, withExtension: nil) { return u }
        let base = name.replacingOccurrences(of: ".tar.gz", with: "")
        if let u = Bundle.main.url(forResource: base, withExtension: "tar.gz") { return u }
        let res = Bundle.main.resourcePath ?? ""
        let candidate = URL(fileURLWithPath: res).appendingPathComponent("payload/\(name)")
        if FileManager.default.fileExists(atPath: candidate.path) { return candidate }
        return nil
    }

    private func pythonHome() -> String {
        if let res = Bundle.main.resourcePath {
            let modern = res + "/python/lib/python3.12"
            if FileManager.default.fileExists(atPath: modern) {
                return res + "/python"
            }
            let zip = res + "/python/lib/python312.zip"
            if FileManager.default.fileExists(atPath: zip) { return res + "/python" }
        }
        return Bundle.main.bundlePath
    }

    private func bootPython(home: String) throws {
        setenv("PYTHONHOME", home, 1)
        let res = Bundle.main.resourcePath ?? ""
        let sitePkgs = res + "/payload/site-packages"
        setenv("PYTHONPATH", sitePkgs + ":" + home + "/lib/python3.12/site-packages", 1)
        setenv("PROTOCOL_BUFFERS_PYTHON_IMPLEMENTATION", "python", 1)
        setenv("PYTHONUNBUFFERED", "1", 1)
        Py_Initialize()
        append("python \(String(cString: Py_GetVersion()))")
        append("site-packages: \(sitePkgs)")
    }

    private func runPython(_ code: String) {
        code.withCString { ptr in
            PyRun_SimpleString(ptr)
        }
    }

    func start() {
        guard !running else { return }
        running = true
        startKeepAlive()
        thread = Thread { [weak self] in
            guard let self = self else { return }
            do {
                let dir = try self.preparePayload()
                let serverDir = dir.appendingPathComponent("out/game_server")
                FileManager.default.changeCurrentDirectoryPath(serverDir.path)
                self.append("cwd=\(serverDir.path)")
                // the ios client talks to loopback only
                setenv("GS_TCP_HOST", "127.0.0.1", 1)
                setenv("OVERFIELD_BIND", "127.0.0.1", 1)
                setenv("OVERFIELD_UID", "100000", 1)
                self.append("starting out/game_server/server.py")
                let py = """
                import os, runpy, sys
                sys.argv = ['server.py']
                os.environ['PYTHONUNBUFFERED'] = '1'
                runpy.run_path('server.py', run_name='__main__')
                """
                self.runPython(py)
            } catch {
                self.append("start failed: \(error.localizedDescription)")
            }
            self.running = false
        }
        thread?.start()
        status = "running"
    }

    func stop() {
        runPython("import os, signal; os.kill(os.getpid(), signal.SIGTERM)")
        status = "stopping"
    }
}
