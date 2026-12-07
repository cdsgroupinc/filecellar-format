import FileCellarReading
import Foundation
#if canImport(Darwin)
import Darwin
#else
import Glibc
#endif

let commands = Commands(askSecret: {
    // Asked for only at a terminal, without showing what's typed.
    guard isatty(STDIN_FILENO) != 0, let typed = getpass("Kit secret: ") else { return nil }
    return String(cString: typed)
})
exit(commands.run(Array(CommandLine.arguments.dropFirst())))
