// A logged-in token's expiry, read as the canonical's Number() reads it.
//
// RUN: make test
//
// The reader is internal to the plugins, so this is built with its source
// file rather than with the module, and it links no plugin.

import Foundation
import Sekreto

// Each row is a text and the seconds from now to its renew time in the
// canonical port: never, a count, or 1e30 for a time past any process.
let EXPIRIES: [(String, String, String)] = [
  ("plain", "3600", "3540"),
  ("spaces", " 3600 ", "3540"),
  ("tabnl", "\t3600\n", "3540"),
  ("lead-nbsp", "\u{a0}3600", "3540"),
  ("trail-ideosp", "3600\u{3000}", "3540"),
  ("lead-feff", "\u{feff}3600", "3540"),
  ("lead-ls", "\u{2028}3600", "3540"),
  ("lead-nel", "\u{85}3600", "never"),
  ("trail-nel", "3600\u{85}", "never"),
  ("lead-zwsp", "\u{200b}3600", "never"),
  ("hex", "0x10", "1"),
  ("hex-upper", "0X1F4", "440"),
  ("hex-spaces", " 0x1F4 ", "440"),
  ("octal", "0o1750", "940"),
  ("binary", "0b1111101000", "940"),
  ("hex-neg", "-0x10", "never"),
  ("hex-plus", "+0x10", "never"),
  ("hex-empty", "0x", "never"),
  ("hex-float", "0x1p10", "never"),
  ("octal-bad", "0o8", "never"),
  ("binary-bad", "0b2", "never"),
  ("exp", "1e3", "940"),
  ("exp-upper", "1E3", "940"),
  ("exp-plus", "1e+3", "940"),
  ("exp-neg", "1e-3", "1"),
  ("exp-empty", "1e", "never"),
  ("exp-only", "e3", "never"),
  ("point-lead", ".5e4", "4940"),
  ("point-trail", "5000.", "4940"),
  ("point-trail-exp", "5.e3", "4940"),
  ("point-only", ".", "never"),
  ("half", "0.5", "1"),
  ("plus", "+3600", "3540"),
  ("minus", "-3600", "never"),
  ("plus-only", "+", "never"),
  ("plus-space", "+ 3600", "never"),
  ("two-signs", "--3600", "never"),
  ("infinity", "Infinity", "never"),
  ("plus-infinity", "+Infinity", "never"),
  ("minus-infinity", "-Infinity", "never"),
  ("infinity-lower", "infinity", "never"),
  ("inf", "inf", "never"),
  ("nan-lower", "nan", "never"),
  ("nan", "NaN", "never"),
  ("underscore", "1_000", "never"),
  ("suffix-d", "1000d", "never"),
  ("suffix-f", "1000f", "never"),
  ("suffix-n", "1000n", "never"),
  ("suffix-l", "1000L", "never"),
  ("arabic-digits", "\u{661}\u{660}\u{660}\u{660}", "never"),
  ("fullwidth-digits", "\u{ff11}\u{ff10}\u{ff10}\u{ff10}", "never"),
  ("empty", "", "never"),
  ("blank", "   ", "never"),
  ("comma-group", "1,000", "never"),
  ("comma-point", "1000,5", "never"),
  ("trailing-text", "3600abc", "never"),
  ("inner-space", "36 00", "never"),
  ("huge-exp", "1e400", "never"),
  ("big", "1e30", "1e30"),
  ("big-digits", "1000000000000000000000000000000", "1e30"),
  ("lead-zeros", "00500", "440"),
  ("zero", "0", "never"),
  ("neg-zero", "-0", "never"),
  ("true-text", "true", "never"),
  ("null-text", "null", "never"),
]

func leadof(_ value: Json) -> String {
  let at = renewtime(value)
  if Double.greatestFiniteMagnitude <= at { return "never" }

  let ahead = (at - nowms()) / 1000
  if !(0 < ahead) { return "past" }

  return 1e9 <= ahead ? "1e30" : String(Int(ahead.rounded()))
}

func rowsapart() -> [String] {
  let nines = String(repeating: "9", count: 1000)
  let zeros = String(repeating: "0", count: 1000)
  var rows = EXPIRIES.map { ($0.0, Json.str($0.1), $0.2) }

  // The canonical's renew time is past a double at the largest one, which
  // is never there too.
  let edges: [(String, String, String)] = [
    ("a thousand digits", nines, "never"),
    ("a thousand digits below zero", "-" + nines, "never"),
    ("a thousand hex digits", "0x" + String(repeating: "f", count: 1000), "never"),
    ("256 hex digits", "0x" + String(repeating: "f", count: 256), "never"),
    ("255 hex digits", "0x" + String(repeating: "f", count: 255), "never"),
    ("an exponent of a thousand digits", "1e" + nines, "never"),
    ("an exponent of a thousand digits below zero", "1e-" + nines, "never"),
    ("a thousand zeros after the point", "0." + zeros + "36e1004", "3540"),
    ("a thousand zeros before it", "36" + zeros + "e-998", "3540"),
    ("the largest double", "1.7976931348623157e308", "never"),
    ("past the largest double", "1.7976931348623159e308", "never"),
    ("the least double", "4.9e-324", "1"),
    ("below the least double", "2e-324", "never"),
    ("the largest Int", "9223372036854775807", "1e30"),
    ("past the largest Int", "9223372036854775808", "1e30"),
    ("the largest UInt64", "0xffffffffffffffff", "1e30"),
    ("past the largest UInt64", "0x10000000000000000", "1e30"),
    ("a character past ASCII", "3600\u{ff10}", "never"),
  ]
  rows += edges.map { ($0.0, Json.str($0.1), $0.2) }

  let numbers: [(String, Double, String)] = [
    ("num-3600", 3600, "3540"), ("num-1.5", 1.5, "1"), ("num-1e30", 1e30, "1e30"),
    ("num-0", 0, "never"), ("num-negzero", -0.0, "never"), ("num-neg", -5, "never"),
    ("num-inf", .infinity, "never"), ("num-neginf", -.infinity, "never"),
    ("num-nan", .nan, "never"), ("num-max", .greatestFiniteMagnitude, "never"),
    ("num-least", .leastNonzeroMagnitude, "1"), ("num-int", Double(Int.max), "1e30"),
  ]
  rows += numbers.map { ($0.0, Json.num($0.1), $0.2) }

  return rows.compactMap { label, value, wanted in
    let got = leadof(value)
    return wanted == got ? nil : "\(label): \(wanted), not \(got)"
  }
}

// The language has no whole number of any size, so the port rounds a
// literal in another radix itself: once, half to even.
func radixapart() -> [String] {
  let effs = String(repeating: "f", count: 13)
  let rows: [(String, UInt64)] = [
    ("0x1fffffffffffff", 0x433f_ffff_ffff_ffff),
    ("0x20000000000001", 0x4340_0000_0000_0000),
    ("0x20000000000003", 0x4340_0000_0000_0002),
    ("0x3fffffffffffff", 0x4350_0000_0000_0000),
    ("0x8000000000000400", 0x43e0_0000_0000_0000),
    ("0x8000000000000401", 0x43e0_0000_0000_0001),
    ("0x800000000000040000000000", 0x45e0_0000_0000_0000),
    ("0x800000000000040000000001", 0x45e0_0000_0000_0001),
    ("0o400000000000000001", 0x4340_0000_0000_0000),
    ("0o400000000000000003", 0x4340_0000_0000_0002),
    ("0x" + String(repeating: "f", count: 255), 0x7fb0_0000_0000_0000),
    ("0x" + String(repeating: "f", count: 256), Double.infinity.bitPattern),
    ("0x" + String(repeating: "0", count: 300) + "10", 16.0.bitPattern),
    ("0x" + effs + "8" + String(repeating: "0", count: 242), 0x7fef_ffff_ffff_ffff),
    ("0x" + effs + "c" + String(repeating: "0", count: 242), Double.infinity.bitPattern),
    ("0b" + String(repeating: "1", count: 1024), Double.infinity.bitPattern),
  ]
  var apart = rows.filter { textnumber($0.0).bitPattern != $0.1 }.map { $0.0 }

  for text in ["0x", "0x-1", "-0x10", "+0x10", "0x1g", "0b102", "0o8", "0x\u{ff11}"] {
    if !textnumber(text).isNaN { apart.append(text) }
  }

  return apart
}

@main
struct ExpiryTest {
  static func main() {
    var failcount = 0

    for (name, apart) in [("numberexpiry", rowsapart()), ("radixrounding", radixapart())] {
      print("\(apart.isEmpty ? "ok  " : "FAIL") - \(name)")
      for row in apart { print("       \(row)") }
      failcount += apart.isEmpty ? 0 : 1
    }

    print("\n\(2 - failcount) passed, \(failcount) failed")
    exit(0 == failcount ? 0 : 1)
  }
}
