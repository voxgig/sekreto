// The shared HTTP-JSON round-trip, and the small helpers every remote
// store needs.
//
// Bounded, redirect-refusing and proxy-ignoring. It lives under plugins/
// and not in the core because a chain of built-in kinds must never link a
// socket: the four built-ins read at most a local file, and this is the
// first thing on the other side of that line.
//
// A port of typescript/plugins/httpjson.ts, which is canonical.

import Dispatch
import Foundation

import Sekreto

#if canImport(FoundationNetworking)
  import FoundationNetworking
#endif

/// How long any single vault round-trip may take before it is treated as
/// unreachable. Ports carry the same bound.
let TIMEOUT: Double = 10

/// How much of a response body will be read before the store is treated as
/// having answered incoherently. Ports carry the same bound.
///
/// Far above anything real - the largest legitimate payload this library
/// fetches is Doppler's whole-config download, measured in kilobytes. A
/// bound is needed because the timeout is not one: ten seconds on a
/// loopback or datacentre link is gigabytes, and the body is accumulated
/// in memory before it is parsed. This runs on an application's startup
/// path, so the failure is the application never starting.
let MAXBODY: Int = 8 * 1024 * 1024

/// An environment variable, or nil.
///
/// The core has one of these too, and one `dropsuffix`. They are three
/// lines each, and publishing them from the core instead would put a
/// `getenv` into every consumer's namespace beside the C one it shadows.
/// A module boundary costs something, and this is the whole bill.
func getenv(_ name: String) -> String? {
  return ProcessInfo.processInfo.environment[name]
}

func dropsuffix(_ text: String, _ suffix: String) -> String {
  return text.hasSuffix(suffix) ? String(text.dropLast(suffix.count)) : text
}

func trimslash(_ text: String) -> String {
  return dropsuffix(text, "/")
}

/// A URL without its query string, for a message that must not leak one.
func bare(_ url: String) -> String {
  if let mark = url.firstIndex(of: "?") {
    return String(url[url.startIndex..<mark])
  }
  return url
}

/// One JSON round-trip's result: the status, and the parsed body.
struct Answer {
  let status: Int
  let body: Json?
}

/// The delegate that makes one round-trip behave.
///
/// Redirects are never followed: a vault API does not legitimately
/// redirect, and a followed redirect would carry X-Vault-Token to the
/// redirect's host (and could downgrade https to http), which checkaddr -
/// it only validates the configured address - cannot see. Answering the
/// completion handler with nil hands the redirect response itself back as
/// the result, which the caller then reads as the non-200 it is.
///
/// The body is counted as it arrives and the task cancelled one byte over
/// the bound, so an endless body is refused rather than accumulated in
/// memory until the deadline.
///
/// The session writes the result on its own queue and the caller reads it
/// on another, so both go through the lock: the compiler takes a delegate
/// for `Sendable`, and cannot check that this one is.
final class Roundtrip: NSObject, URLSessionDataDelegate, @unchecked Sendable {

  private let lock = NSLock()
  private var status: Int = 0
  private var framed = true
  private var data = Data()
  private var oversize = false
  private var failure: Error?

  let finished = DispatchSemaphore(value: 0)

  /// What the round trip came to, once `finished` has been signalled.
  var result: (status: Int, framed: Bool, data: Data, oversize: Bool, failure: Error?) {
    return locked { (status, framed, data, oversize, failure) }
  }

  private func locked<T>(_ body: () -> T) -> T {
    lock.lock()
    defer { lock.unlock() }
    return body()
  }

  func urlSession(
    _ session: URLSession,
    dataTask: URLSessionDataTask,
    didReceive response: URLResponse,
    completionHandler: @escaping (URLSession.ResponseDisposition) -> Void
  ) {
    if let http = response as? HTTPURLResponse {
      locked {
        status = http.statusCode
        framed = sized(http.allHeaderFields)
      }
    }
    completionHandler(.allow)
  }

  func urlSession(_ session: URLSession, dataTask: URLSessionDataTask, didReceive chunk: Data) {
    let over: Bool = locked {
      if oversize { return false }

      data.append(chunk)
      oversize = MAXBODY < data.count

      return oversize
    }

    if over { dataTask.cancel() }
  }

  func urlSession(
    _ session: URLSession,
    task: URLSessionTask,
    willPerformHTTPRedirection response: HTTPURLResponse,
    newRequest request: URLRequest,
    completionHandler: @escaping (URLRequest?) -> Void
  ) {
    locked { status = response.statusCode }
    completionHandler(nil)
  }

  func urlSession(_ session: URLSession, task: URLSessionTask, didCompleteWithError error: Error?) {
    locked { failure = error }
    finished.signal()
  }
}

/// One length of digits alone that an Int can hold, and none beside chunks.
/// The client takes a sign, letters behind the digits, and the last of two,
/// which it hands over as one text with a comma.
private func sized(_ head: [AnyHashable: Any]) -> Bool {
  let fields = head.map { (name: "\($0.key)".lowercased(), value: "\($0.value)".lowercased()) }
  let lengths = fields.filter { "content-length" == $0.name }
  guard let length = lengths.first else { return true }

  let digits = length.value.trimmingCharacters(in: .whitespaces)
  return 1 == lengths.count && nil != Int(digits)
    && digits.utf8.allSatisfy { (0x30...0x39).contains($0) }
    && !fields.contains { "transfer-encoding" == $0.name && $0.value.contains("chunked") }
}

/// A header's value as it is sent, without the blanks at its ends. Refused
/// where it is not printable ASCII: the client sends a request without the
/// header that holds a line break.
///
/// INTERNAL: public only so that the port's own tool sends its token so.
public func headervalue(_ name: String, _ value: String, _ url: String) throws -> String {
  let sent = value.trimmingCharacters(in: CharacterSet(charactersIn: "\t\n\r "))
  guard sent.utf8.allSatisfy({ 0x09 == $0 || (0x20...0x7E).contains($0) }) else {
    throw SekretoError(
      "sekreto: cannot send the \(name) header to \(bare(url)): "
        + "it holds a character that no header can carry")
  }
  return sent
}

/// How libcurl begins what it says of TLS, or of a host with no route to
/// it: on Linux these have no code of their own.
private let UNCODED: [String] = [
  "SSL", "OpenSSL", "TLS", "error setting certificate", "Failed to connect to ",
]

/// The client's words where no answer had begun. Behind that they may
/// repeat the answer, so the error is named alone.
private func unanswered(_ failure: Error) -> String {
  guard let known = failure as? URLError else { return "\(type(of: failure))" }

  let text = why(known)

  switch known.code {
  case .cannotFindHost, .cannotConnectToHost, .dnsLookupFailed, .notConnectedToInternet,
    .networkConnectionLost, .timedOut, .secureConnectionFailed, .serverCertificateUntrusted,
    .serverCertificateHasBadDate, .serverCertificateNotYetValid, .serverCertificateHasUnknownRoot:
    return text
  case .unknown where UNCODED.contains(where: { text.hasPrefix($0) }):
    return text
  default:
    return "URLError \(known.errorCode)"
  }
}

/// One JSON round-trip. Network failure is always an error - an
/// unreachable store is a store that could not answer.
func fetchjson(
  _ method: String,
  _ url: String,
  _ headers: Ordered<String> = Ordered<String>(),
  _ body: String? = nil,
  _ refuse: Refuse? = nil
) throws -> Answer {
  if let refused = refuse?(method, url) {
    throw refused
  }

  _ = try splitaddr(bare(url))

  guard let target = URL(string: url) else {
    throw SekretoError("sekreto: not a valid http(s) address: \(bare(url))")
  }

  var request = URLRequest(url: target)
  request.httpMethod = method
  request.timeoutInterval = TIMEOUT

  for (key, value) in headers.pairs {
    request.setValue(try headervalue(key, value, url), forHTTPHeaderField: key)
  }

  if let text = body {
    request.httpBody = Data(text.utf8)
  }

  let config = URLSessionConfiguration.default
  config.timeoutIntervalForRequest = TIMEOUT
  config.timeoutIntervalForResource = TIMEOUT
  config.httpShouldSetCookies = false
  config.urlCache = nil
  config.requestCachePolicy = .reloadIgnoringLocalAndRemoteCacheData
  // A proxy in the environment has sent a Vault token in the clear before,
  // and the GCP and Azure metadata endpoints are not loopback.
  config.connectionProxyDictionary = [:]

  let trip = Roundtrip()
  let session = URLSession(configuration: config, delegate: trip, delegateQueue: nil)

  session.dataTask(with: request).resume()
  trip.finished.wait()
  session.invalidateAndCancel()

  let result = trip.result

  // One byte over the bound is enough to know it was exceeded. An endless
  // body is a store that could not answer, so this raises rather than
  // returning a miss - the latter would fall through to a weaker store on
  // an attacker's cue.
  if result.oversize {
    throw SekretoError("sekreto: oversized response from \(bare(url))")
  }

  if let failure = result.failure {
    throw SekretoError("sekreto: cannot reach \(bare(url)): \(unanswered(failure))")
  }

  if !result.framed {
    throw SekretoError("sekreto: malformed response from \(bare(url))")
  }

  let text = String(decoding: result.data, as: UTF8.self)
  let parsed = Json.parse(text)

  // A success status promised JSON; a body that does not parse means the
  // store could not answer coherently, and treating it as a miss would
  // fall through to a weaker store. Error statuses may carry any body -
  // they are decided on status alone.
  if 200 == result.status && nil == parsed {
    throw SekretoError("sekreto: malformed response from \(bare(url))")
  }

  return Answer(status: result.status, body: parsed)
}

/// JavaScript's white space, which Number() trims. U+FEFF is in it, and
/// U+0085 is not.
///
/// INTERNAL: public only so that the port's own tool reads VAULT_KV with it.
public func jsspace(_ scalar: Unicode.Scalar) -> Bool {
  switch scalar.value {
  case 0x09...0x0D, 0x20, 0xA0, 0x1680, 0x2000...0x200A, 0x2028, 0x2029, 0x202F, 0x205F, 0x3000,
    0xFEFF:
    return true
  default:
    return false
  }
}

private func issign(_ ch: UInt8) -> Bool {
  return UInt8(ascii: "+") == ch || UInt8(ascii: "-") == ch
}

private func digitrun(_ text: [UInt8], _ from: Int) -> Int {
  var at = from
  while at < text.count && (0x30...0x39).contains(text[at]) { at += 1 }
  return at
}

private func isdecimal(_ literal: [UInt8]) -> Bool {
  var at = digitrun(literal, 0)
  var digits = at

  if at < literal.count && UInt8(ascii: ".") == literal[at] {
    let end = digitrun(literal, at + 1)
    digits += end - (at + 1)
    at = end
  }

  if 0 == digits { return false }

  if at < literal.count && UInt8(ascii: "e") == literal[at] | 0x20 {
    var from = at + 1
    if from < literal.count && issign(literal[from]) { from += 1 }

    at = digitrun(literal, from)
    if at == from { return false }
  }

  return at == literal.count
}

// Rounded once: the leading bits a UInt64 holds, with one more that says
// whether any bit after them was set, times a power of two.
private func radixed(_ digits: [UInt8], _ bits: Int) -> Double {
  var kept: UInt64 = 0
  var dropped = 0
  var sticky = false

  for ch in digits {
    guard let digit = Character(Unicode.Scalar(ch)).hexDigitValue, digit < 1 << bits else {
      return .nan
    }

    for bit in stride(from: bits - 1, through: 0, by: -1) {
      let set = 1 == (digit >> bit) & 1
      if 0 == kept >> 63 {
        kept = kept << 1 | (set ? 1 : 0)
      } else {
        dropped += 1
        sticky = sticky || set
      }
    }
  }

  return Double(sign: .plus, exponent: dropped, significand: Double(kept | (sticky ? 1 : 0)))
}

/// Text as the canonical's Number() reads it: NaN where it is no number
/// there. `Double(text)` alone reads more: "inf", "nan" and "0x1p10".
func textnumber(_ text: String) -> Double {
  let scalars = Array(text.unicodeScalars)
  var from = 0
  var upto = scalars.count
  while from < upto && jsspace(scalars[from]) { from += 1 }
  while from < upto && jsspace(scalars[upto - 1]) { upto -= 1 }

  var literal: [UInt8] = []
  for scalar in scalars[from..<upto] {
    guard scalar.isASCII else { return .nan }
    literal.append(UInt8(scalar.value))
  }

  if literal.isEmpty { return 0 }

  if 2 < literal.count && UInt8(ascii: "0") == literal[0] {
    switch literal[1] | 0x20 {
    case UInt8(ascii: "x"): return radixed(Array(literal[2...]), 4)
    case UInt8(ascii: "o"): return radixed(Array(literal[2...]), 3)
    case UInt8(ascii: "b"): return radixed(Array(literal[2...]), 1)
    default: break
    }
  }

  let sign: Double = UInt8(ascii: "-") == literal[0] ? -1 : 1
  if issign(literal[0]) { literal.removeFirst() }

  if Array("Infinity".utf8) == literal { return sign * .infinity }
  if !isdecimal(literal) { return .nan }

  return sign * (Double(String(decoding: literal, as: UTF8.self)) ?? .nan)
}

/// When a logged-in token must be renewed, from its expiry in seconds (a
/// JSON number, or a string as Azure IMDS sends it, read as the canonical's
/// Number() reads it): now + max(seconds - 60, 1). A missing or zero expiry
/// means never renew.
func renewtime(_ expires: Json?) -> Double {
  var seconds: Double = 0

  if let value = expires?.asnum {
    seconds = value
  } else if let text = expires?.asstr {
    seconds = textnumber(text)
  }

  if !(0 < seconds) { return Double.greatestFiniteMagnitude }

  return nowms() + max(seconds - 60, 1) * 1000
}

func nowms() -> Double {
  return Date().timeIntervalSince1970 * 1000
}

// -------------------------------------------------------------- base64

// Decoding a store's answer, not signing a request: GCP Secret Manager and
// Azure Key Vault both hand back base64, and neither needs a hash. It sits
// here rather than in Crypto.swift so that a chain naming one of them
// compiles no SHA-256 - which is the same reason Crypto.swift is not in the
// core.

/// Decode standard base64, strictly.
///
/// Strict on purpose: a lenient decoder skips bytes outside the alphabet
/// and hands back plausible bytes for a corrupted payload, which are then
/// returned as the secret. Whitespace is stripped first because the
/// canonical function accepts embedded newlines - a PEM body or a wrapped
/// AWS SecretBinary - and everything else is refused.
public func unbase64(_ text: String) -> String? {
  var clean = ""

  for ch in text.unicodeScalars {
    if " " == ch || "\n" == ch || "\r" == ch || "\t" == ch { continue }
    clean.unicodeScalars.append(ch)
  }

  let chars = Array(clean.utf8)
  if 0 != chars.count % 4 { return nil }

  var padding = 0
  var body = chars

  while 0 < body.count, 0x3d == body[body.count - 1] {  // '='
    padding += 1
    body.removeLast()
    if 2 < padding { return nil }
  }

  var accumulator: UInt32 = 0
  var bits = 0
  var out: [UInt8] = []

  for byte in body {
    guard let sextet = b64value(byte) else { return nil }
    accumulator = (accumulator << 6) | UInt32(sextet)
    bits += 6

    if 8 <= bits {
      bits -= 8
      out.append(UInt8((accumulator >> UInt32(bits)) & 0xff))
    }
  }

  return String(decoding: out, as: UTF8.self)
}

private func b64value(_ byte: UInt8) -> UInt8? {
  switch byte {
  case 0x41...0x5a: return byte - 0x41  // A-Z
  case 0x61...0x7a: return byte - 0x61 + 26  // a-z
  case 0x30...0x39: return byte - 0x30 + 52  // 0-9
  case 0x2b: return 62  // +
  case 0x2f: return 63  // /
  default: return nil
  }
}

// ------------------------------------------------------ percent-encoding

// Here rather than in Sigv4.swift, where it started, because four of the
// HTTP plugins need it and only one of them signs anything: a chain naming
// Azure Key Vault should not compile request signing to get an escaped
// query parameter. `make lean` is what found it.

/// RFC 3986 escaping, which is stricter than the usual URL encoder: AWS
/// wants everything but unreserved characters escaped, with uppercase hex.
/// `!'()*` are escaped too, which is where this differs from the encoders
/// most standard libraries offer.
public func uriescape(_ text: String) -> String {
  var out = ""

  for byte in Array(text.utf8) {
    let ch = Character(Unicode.Scalar(byte))

    if ("A" <= ch && "Z" >= ch) || ("a" <= ch && "z" >= ch) || ("0" <= ch && "9" >= ch)
      || "-" == ch || "_" == ch || "." == ch || "~" == ch
    {
      out.append(ch)
    } else {
      out += String(format: "%%%02X", byte)
    }
  }

  return out
}
