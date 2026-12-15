import Consumer
import XCTest

final class ConsumerTests: XCTestCase {
    func testNativeLibraryLoads() {
        XCTAssertEqual(fileLength(), 16637)
    }
}
