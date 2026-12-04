import Foundation

/// ISO-8601-Zeitstempel der Web-App. System.Text.Json schreibt bis zu sieben Nachkommastellen und
/// bei `DateTime` aus SQL (Kind=Unspecified) keine Zone – solche Werte gelten als UTC.
public enum ISODate {
    public static func parse(_ text: String) -> Date? {
        let s = Array(text.utf8)
        func number(_ from: Int, _ count: Int) -> Int? {
            guard from + count <= s.count else { return nil }
            var value = 0
            for i in from..<(from + count) {
                let c = s[i]
                guard c >= 48, c <= 57 else { return nil }
                value = value * 10 + Int(c - 48)
            }
            return value
        }
        func char(_ i: Int, _ expected: Character) -> Bool {
            i < s.count && s[i] == expected.asciiValue
        }

        guard let year = number(0, 4), char(4, "-"), let month = number(5, 2), char(7, "-"), let day = number(8, 2),
              char(10, "T"), let hour = number(11, 2), char(13, ":"), let minute = number(14, 2), char(16, ":"),
              let second = number(17, 2),
              (1...12).contains(month), (1...31).contains(day), hour < 24, minute < 60, second < 61
        else { return nil }

        var index = 19
        var fraction = 0.0
        if char(index, ".") {
            index += 1
            var scale = 0.1
            let start = index
            while index < s.count, s[index] >= 48, s[index] <= 57 {
                fraction += Double(s[index] - 48) * scale
                scale /= 10
                index += 1
            }
            guard index > start else { return nil }
        }

        var offsetSeconds = 0
        if index < s.count {
            if char(index, "Z"), index + 1 == s.count {
                index += 1
            } else if char(index, "+") || char(index, "-"), let oh = number(index + 1, 2), char(index + 3, ":"),
                      let om = number(index + 4, 2), index + 6 == s.count {
                offsetSeconds = (oh * 3600 + om * 60) * (char(index, "-") ? -1 : 1)
                index += 6
            } else {
                return nil
            }
        }

        var components = DateComponents()
        (components.year, components.month, components.day) = (year, month, day)
        (components.hour, components.minute, components.second) = (hour, minute, second)
        components.timeZone = TimeZone(identifier: "UTC")
        var calendar = Calendar(identifier: .gregorian)
        calendar.timeZone = TimeZone(identifier: "UTC")!
        guard let base = calendar.date(from: components), calendar.component(.day, from: base) == day else { return nil }
        return base.addingTimeInterval(fraction - Double(offsetSeconds))
    }
}

extension JSONDecoder {
    /// Decoder für alle Antworten der Web-App.
    public static var fileAudit: JSONDecoder {
        let decoder = JSONDecoder()
        decoder.dateDecodingStrategy = .custom { decoder in
            let container = try decoder.singleValueContainer()
            let text = try container.decode(String.self)
            guard let date = ISODate.parse(text) else {
                throw DecodingError.dataCorruptedError(in: container, debugDescription: "Ungültiger Zeitstempel")
            }
            return date
        }
        return decoder
    }
}

extension JSONEncoder {
    /// Encoder für Anfragen und den Offline-Speicher (ISO 8601, UTC).
    public static var fileAudit: JSONEncoder {
        let encoder = JSONEncoder()
        encoder.dateEncodingStrategy = .iso8601
        encoder.outputFormatting = [.sortedKeys]
        return encoder
    }
}
