import AppKit
import Foundation

let transient = NSPasteboard.PasteboardType("org.nspasteboard.TransientType")
let concealed = NSPasteboard.PasteboardType("org.nspasteboard.ConcealedType")

func write(_ value: String, to pasteboard: NSPasteboard) -> Bool {
    let item = NSPasteboardItem()
    guard item.setString(value, forType: .string),
          item.setData(Data(), forType: transient),
          item.setData(Data(), forType: concealed) else {
        return false
    }
    pasteboard.clearContents()
    return pasteboard.writeObjects([item])
}

#if CLIPBOARD_TEST
let pasteboard = NSPasteboard.withUniqueName()
let testValue = "synthetic-only clipboard test"
let success = write(testValue, to: pasteboard)
    && pasteboard.string(forType: .string) == testValue
    && pasteboard.types?.contains(transient) == true
    && pasteboard.types?.contains(concealed) == true
pasteboard.releaseGlobally()
exit(success ? 0 : 1)
#else
let input = FileHandle.standardInput.readDataToEndOfFile()
guard let value = String(data: input, encoding: .utf8), !value.isEmpty else {
    exit(1)
}
exit(write(value, to: .general) ? 0 : 1)
#endif
