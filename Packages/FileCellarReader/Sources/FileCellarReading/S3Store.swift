import FileCellarFormat
import Foundation
#if canImport(FoundationNetworking)
import FoundationNetworking
#endif
#if canImport(FoundationXML)
import FoundationXML
#endif
#if canImport(CryptoKit)
import CryptoKit
#else
@preconcurrency import Crypto // swift-crypto does not mark its key types Sendable
#endif

/// A Repository in an S3-compatible bucket, read only: `s3://bucket/prefix`. Credentials come from the environment, as the
/// AWS tools take them: AWS_ACCESS_KEY_ID, AWS_SECRET_ACCESS_KEY, AWS_SESSION_TOKEN if there is one, and AWS_REGION
/// (us-east-1 if unset). For a provider other than AWS, such as Backblaze B2 or Wasabi, AWS_ENDPOINT_URL names its endpoint,
/// which is then addressed path-style.
public struct S3Store: Store {
    let endpoint: URL
    let pathStyle: Bool
    let bucket: String
    /// No leading or trailing "/"; empty for the bucket's top.
    let prefix: String
    let signer: SigV4
    let sessionToken: String?
    /// Sends a request and waits for its answer; a test answers instead.
    var transport: @Sendable (URLRequest) throws -> (status: Int, body: Data) = Fetch.run
    /// Waits between tries; a test notes how long instead.
    var pause: @Sendable (TimeInterval) -> Void = { Thread.sleep(forTimeInterval: $0) }

    /// The pauses before each try again, doubling (#989): a request the bucket couldn't answer for now, one that timed out
    /// or couldn't connect, a 5xx or a 429 asking it to slow down, is tried five times in all, over about eight seconds.
    static let pauses: [TimeInterval] = [0.5, 1, 2, 4]

    /// A request that got no answer at all: no connection, or one that timed out.
    struct Unreached: Error, Equatable {
        let words: String
    }

    public init(url: String, environment: [String: String]) throws {
        guard url.hasPrefix("s3://") else { throw ReaderError.usage("\(url) isn't an s3:// URL") }
        let rest = url.dropFirst(5)
        let bucket = String(rest.prefix { $0 != "/" })
        guard !bucket.isEmpty else { throw ReaderError.usage("\(url) names no bucket") }
        let prefix = rest.dropFirst(bucket.count).split(separator: "/").joined(separator: "/")
        guard let accessKey = environment["AWS_ACCESS_KEY_ID"], let secretKey = environment["AWS_SECRET_ACCESS_KEY"] else {
            throw ReaderError.usage("Reading a bucket needs AWS_ACCESS_KEY_ID and AWS_SECRET_ACCESS_KEY in the environment")
        }
        let region = environment["AWS_REGION"] ?? environment["AWS_DEFAULT_REGION"] ?? "us-east-1"
        let endpoint: URL
        let pathStyle: Bool
        if let given = environment["AWS_ENDPOINT_URL_S3"] ?? environment["AWS_ENDPOINT_URL"] {
            guard let parsed = URL(string: given), parsed.scheme == "https" || parsed.scheme == "http", parsed.host != nil else {
                throw ReaderError.usage("AWS_ENDPOINT_URL isn't a URL: \(given)")
            }
            (endpoint, pathStyle) = (parsed, true)
        } else {
            (endpoint, pathStyle) = (URL(string: "https://\(bucket).s3.\(region).amazonaws.com")!, false)
        }
        self.init(endpoint: endpoint, pathStyle: pathStyle, bucket: bucket, prefix: prefix,
                  signer: SigV4(accessKey: accessKey, secretKey: secretKey, region: region), sessionToken: environment["AWS_SESSION_TOKEN"])
    }

    /// The cloud copy a recovery kit made for managed storage names, read with the key it carries (#992): at `prefix` in
    /// its bucket, the Device's own when not given.
    public init(kitStorage storage: KitStorage, prefix: String? = nil) throws {
        guard let endpoint = URL(string: storage.endpoint), endpoint.scheme == "https", endpoint.host != nil else {
            throw ReaderError.notUnderstood("the kit's cloud copy isn't at an https:// endpoint: \(storage.endpoint)")
        }
        let prefix = (prefix ?? storage.prefix).split(separator: "/").joined(separator: "/")
        self.init(endpoint: endpoint, pathStyle: true, bucket: storage.bucket, prefix: prefix,
                  signer: SigV4(accessKey: storage.keyID, secretKey: storage.secret, region: storage.region), sessionToken: nil)
    }

    init(endpoint: URL, pathStyle: Bool, bucket: String, prefix: String, signer: SigV4, sessionToken: String?) {
        (self.endpoint, self.pathStyle, self.bucket, self.prefix, self.signer, self.sessionToken) = (endpoint, pathStyle, bucket, prefix, signer, sessionToken)
    }

    public var location: String { "s3://\(bucket)/\(prefix)" }

    private func key(_ path: String) -> String { prefix.isEmpty ? path : prefix + "/" + path }

    public func list(_ folder: String) throws -> [String] {
        let start = key(folder) + "/"
        return try listing(prefix: start, delimiter: nil).keys.map { folder + "/" + $0.dropFirst(start.count) }.sorted()
    }

    public func get(_ path: String) throws -> Data {
        let answer = try send(key: key(path), query: [])
        if answer.status == 404 { throw ReaderError.missing(location + "/" + path) }
        guard answer.status == 200 else { throw ReaderError.storage("Reading \(path) from the bucket answered \(answer.status)") }
        return answer.body
    }

    public func subfolders() throws -> [String] {
        let start = prefix.isEmpty ? "" : prefix + "/"
        return try listing(prefix: start, delimiter: "/").folders.map { String($0.dropFirst(start.count).dropLast()) }.sorted()
    }

    public func descending(into name: String) -> Store {
        var store = S3Store(endpoint: endpoint, pathStyle: pathStyle, bucket: bucket, prefix: key(name), signer: signer, sessionToken: sessionToken)
        (store.transport, store.pause) = (transport, pause)
        return store
    }

    /// ListObjectsV2, every page.
    private func listing(prefix: String, delimiter: String?) throws -> (keys: [String], folders: [String]) {
        var keys: [String] = [], folders: [String] = []
        var token: String?
        repeat {
            var query = [("list-type", "2"), ("prefix", prefix)]
            if let delimiter { query.append(("delimiter", delimiter)) }
            if let token { query.append(("continuation-token", token)) }
            let answer = try send(key: nil, query: query)
            guard answer.status == 200 else { throw ReaderError.storage("Listing the bucket answered \(answer.status)") }
            let page = ListingPage(answer.body)
            keys += page.keys
            folders += page.folders
            token = page.truncated ? page.next : nil
        } while token != nil
        return (keys, folders)
    }

    /// One request, tried again after a pause while the bucket can't answer it for now; the last answer, or why there was none.
    private func send(key: String?, query: [(String, String)]) throws -> (status: Int, body: Data) {
        var tries = 0
        while true {
            tries += 1
            let last = tries > Self.pauses.count
            do {
                // Signed afresh each time, as its date must be near the request's.
                let answer = try transport(request(key: key, query: query))
                if last || (answer.status < 500 && answer.status != 429) { return answer }
            } catch let unreached as Unreached {
                if last { throw ReaderError.storage("The bucket couldn't be reached, after \(tries) tries: \(unreached.words)") }
            }
            pause(Self.pauses[tries - 1])
        }
    }

    private func request(key: String?, query: [(String, String)]) throws -> URLRequest {
        // The path as signed: the object's key, unencoded, after the bucket when addressed path-style.
        var path = endpoint.path.hasSuffix("/") ? String(endpoint.path.dropLast()) : endpoint.path
        if pathStyle { path += "/" + bucket }
        path += "/" + (key ?? "")
        var components = URLComponents()
        components.scheme = endpoint.scheme
        components.host = endpoint.host
        components.port = endpoint.port
        components.percentEncodedPath = path.split(separator: "/", omittingEmptySubsequences: false).map { SigV4.encode(String($0)) }.joined(separator: "/")
        if !query.isEmpty {
            components.percentEncodedQuery = query.map { "\(SigV4.encode($0.0))=\(SigV4.encode($0.1))" }.joined(separator: "&")
        }
        guard let url = components.url else { throw ReaderError.storage("Can't make a request for \(key ?? "the listing")") }
        let date = Date()
        let empty = SigV4.hex(of: Data())
        var headers = ["host": endpoint.port.map { "\(endpoint.host!):\($0)" } ?? endpoint.host!, "x-amz-date": SigV4.stamps(date).stamp,
                       "x-amz-content-sha256": empty]
        if let sessionToken { headers["x-amz-security-token"] = sessionToken }
        var request = URLRequest(url: url)
        request.httpMethod = "GET"
        for (name, value) in headers where name != "host" { request.setValue(value, forHTTPHeaderField: name) }
        request.setValue(signer.authorization(method: "GET", path: path, query: query, headers: headers, payloadHash: empty, date: date),
                         forHTTPHeaderField: "Authorization")
        return request
    }
}

/// One request, waited for: the reader works one object at a time.
final class Fetch: @unchecked Sendable {
    private let done = DispatchSemaphore(value: 0)
    private var result: Result<(Int, Data), Error> = .failure(ReaderError.storage("No answer"))

    static func run(_ request: URLRequest) throws -> (status: Int, body: Data) {
        let fetch = Fetch()
        let task = URLSession.shared.dataTask(with: request) { data, response, error in
            if let error {
                fetch.result = .failure(S3Store.Unreached(words: error.localizedDescription))
            } else {
                fetch.result = .success(((response as? HTTPURLResponse)?.statusCode ?? 0, data ?? Data()))
            }
            fetch.done.signal()
        }
        task.resume()
        fetch.done.wait()
        let (status, body) = try fetch.result.get()
        return (status, body)
    }
}

/// A ListObjectsV2 answer: its keys, its common prefixes, and where the next page starts.
private final class ListingPage: NSObject, XMLParserDelegate {
    var keys: [String] = []
    var folders: [String] = []
    var truncated = false
    var next: String?
    private var path: [String] = []
    private var text = ""

    init(_ xml: Data) {
        super.init()
        let parser = XMLParser(data: xml)
        parser.delegate = self
        parser.parse()
    }

    func parser(_ parser: XMLParser, didStartElement name: String, namespaceURI: String?, qualifiedName: String?, attributes: [String: String] = [:]) {
        path.append(name)
        text = ""
    }

    func parser(_ parser: XMLParser, foundCharacters string: String) {
        text += string
    }

    func parser(_ parser: XMLParser, didEndElement name: String, namespaceURI: String?, qualifiedName: String?) {
        switch (path.dropLast().last, name) {
        case ("Contents", "Key"): keys.append(text)
        case ("CommonPrefixes", "Prefix"): folders.append(text)
        case ("ListBucketResult", "IsTruncated"): truncated = text == "true"
        case ("ListBucketResult", "NextContinuationToken"): next = text
        default: break
        }
        path.removeLast()
        text = ""
    }
}

/// AWS Signature Version 4, as S3 and the services compatible with it take it: the method, path, query, the headers
/// given and the payload's hash, signed with a key derived from the secret, the day, the region and the service.
struct SigV4: Sendable {
    let accessKey: String
    let secretKey: String
    let region: String
    var service = "s3"

    /// The Authorization header. `path` is unencoded, with its leading "/".
    func authorization(method: String, path: String, query: [(String, String)], headers: [String: String], payloadHash: String, date: Date) -> String {
        let (stamp, day) = Self.stamps(date)
        let canonicalHeaders = headers.map { (name: $0.key.lowercased(), value: $0.value.trimmingCharacters(in: .whitespaces)) }.sorted { $0.name < $1.name }
        let signedHeaders = canonicalHeaders.map(\.name).joined(separator: ";")
        let canonicalQuery = query.map { (Self.encode($0.0), Self.encode($0.1)) }.sorted { $0 < $1 }.map { "\($0.0)=\($0.1)" }.joined(separator: "&")
        let canonicalPath = path.split(separator: "/", omittingEmptySubsequences: false).map { Self.encode(String($0)) }.joined(separator: "/")
        let canonicalRequest = [method, canonicalPath, canonicalQuery, canonicalHeaders.map { "\($0.name):\($0.value)\n" }.joined(), signedHeaders, payloadHash]
            .joined(separator: "\n")
        let scope = "\(day)/\(region)/\(service)/aws4_request"
        let toSign = ["AWS4-HMAC-SHA256", stamp, scope, Self.hex(of: Data(canonicalRequest.utf8))].joined(separator: "\n")
        var key = SymmetricKey(data: Data("AWS4\(secretKey)".utf8))
        for part in [day, region, service, "aws4_request"] { key = SymmetricKey(data: Self.hmac(key, part)) }
        let signature = Self.hmac(key, toSign).map { String(format: "%02x", $0) }.joined()
        return "AWS4-HMAC-SHA256 Credential=\(accessKey)/\(scope), SignedHeaders=\(signedHeaders), Signature=\(signature)"
    }

    /// The x-amz-date stamp, and its day, in UTC.
    static func stamps(_ date: Date) -> (stamp: String, day: String) {
        let stamp = Layout.stamp(Int64(date.timeIntervalSince1970))
        return (stamp, String(stamp.prefix(8)))
    }

    static func hex(of data: Data) -> String {
        SHA256.hash(data: data).map { String(format: "%02x", $0) }.joined()
    }

    private static func hmac(_ key: SymmetricKey, _ text: String) -> Data {
        Data(HMAC<SHA256>.authenticationCode(for: Data(text.utf8), using: key))
    }

    /// Percent-encodes all but the unreserved characters, as SigV4 asks.
    static func encode(_ text: String) -> String {
        let unreserved = CharacterSet(charactersIn: "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_.~")
        return text.addingPercentEncoding(withAllowedCharacters: unreserved) ?? text
    }
}
