import Foundation

/// HTTP-Transport (in der App `URLSession`, in Tests eine Attrappe).
public protocol HTTPTransport: Sendable {
    func data(for request: URLRequest) async throws -> (Data, HTTPURLResponse)
}

extension URLSession: HTTPTransport {
    public func data(for request: URLRequest) async throws -> (Data, HTTPURLResponse) {
        let (data, response) = try await data(for: request, delegate: nil)
        guard let http = response as? HTTPURLResponse else { throw URLError(.badServerResponse) }
        return (data, http)
    }
}

/// Fehler der REST-Aufrufe, mit deutschen Meldungen für die Oberfläche.
public enum APIError: Error, Equatable, LocalizedError {
    /// Token fehlt, ist abgelaufen oder widerrufen (401).
    case unauthorized
    /// Rolle reicht nicht (403).
    case forbidden
    /// Server nicht erreichbar (kein Netz, DNS, TLS, Zeitüberschreitung).
    case offline
    /// Sonstige Fehlerantwort mit Titel aus den ProblemDetails.
    case server(status: Int, message: String)
    /// Antwort passt nicht zum Vertrag.
    case invalidResponse

    public var errorDescription: String? {
        switch self {
        case .unauthorized: "Die Sitzung ist abgelaufen. Bitte erneut anmelden."
        case .forbidden: "Für diese Aktion fehlt die Berechtigung."
        case .offline: "Der Server ist nicht erreichbar."
        case let .server(status, message): message.isEmpty ? "Serverfehler (HTTP \(status))." : message
        case .invalidResponse: "Unerwartete Antwort des Servers."
        }
    }
}

/// Authentifizierter Zugriff auf die REST-API der Web-App.
public struct APIClient: Sendable {
    public let address: ServerAddress
    private let token: String?
    private let http: any HTTPTransport
    private let onUnauthorized: (@Sendable () async -> Void)?

    public init(address: ServerAddress, token: String?, http: any HTTPTransport,
                onUnauthorized: (@Sendable () async -> Void)? = nil) {
        self.address = address
        self.token = token
        self.http = http
        self.onUnauthorized = onUnauthorized
    }

    /// GET mit JSON-Antwort.
    public func get<T: Decodable>(_ path: String, query: [URLQueryItem] = []) async throws -> T {
        let data = try await perform("GET", path, query: query, body: nil)
        do {
            return try JSONDecoder.fileAudit.decode(T.self, from: data)
        } catch {
            throw APIError.invalidResponse
        }
    }

    /// Aufruf ohne ausgewertete Antwort (PUT/POST).
    public func send(_ method: String, _ path: String, body: (any Encodable & Sendable)? = nil) async throws {
        _ = try await perform(method, path, query: [], body: body)
    }

    /// Aufruf mit JSON-Antwort und optionalem Rumpf.
    public func post<T: Decodable>(_ path: String, body: (any Encodable & Sendable)? = nil) async throws -> T {
        let data = try await perform("POST", path, query: [], body: body)
        do {
            return try JSONDecoder.fileAudit.decode(T.self, from: data)
        } catch {
            throw APIError.invalidResponse
        }
    }

    private func perform(_ method: String, _ path: String, query: [URLQueryItem], body: (any Encodable & Sendable)?) async throws -> Data {
        var url = address.endpoint(path)
        if !query.isEmpty { url.append(queryItems: query) }
        var request = URLRequest(url: url, cachePolicy: .reloadIgnoringLocalCacheData, timeoutInterval: 30)
        request.httpMethod = method
        request.setValue("application/json", forHTTPHeaderField: "Accept")
        if let token { request.setValue("Bearer \(token)", forHTTPHeaderField: "Authorization") }
        if let body {
            request.setValue("application/json", forHTTPHeaderField: "Content-Type")
            request.httpBody = try JSONEncoder.fileAudit.encode(body)
        }

        let data: Data
        let response: HTTPURLResponse
        do {
            (data, response) = try await http.data(for: request)
        } catch is CancellationError {
            throw CancellationError()
        } catch let error as URLError where error.code == .cancelled {
            throw CancellationError()
        } catch {
            throw APIError.offline
        }

        switch response.statusCode {
        case 200..<300:
            return data
        case 401:
            await onUnauthorized?()
            throw APIError.unauthorized
        case 403:
            throw APIError.forbidden
        default:
            let problem = try? JSONDecoder.fileAudit.decode(ProblemDetails.self, from: data)
            throw APIError.server(status: response.statusCode, message: problem?.title ?? "")
        }
    }
}
