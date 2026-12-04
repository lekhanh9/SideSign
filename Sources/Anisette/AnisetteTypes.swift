//
//  AnisetteTypes.swift
//  SideSign
//

import Foundation
#if canImport(AnisetteToolkit)
import AnisetteToolkit
#endif

public enum AnisetteConstants {
    // Apple GrandSlam's `com.apple.gs.xcode.auth` apptokens endpoint rejects non-macOS
    // client info (including iOS/Android/Windows) with error -80046 since Oct 2026,
    // legacy macOS 10.12.6 with -22410, and lowercase `macOS;` at the edge with HTTP 503
    // since Nov 20 2026. Keep the verified current `Mac OS X;` + macOS 27.x CFNetwork/Darwin pair.
    public static let defaultClientInfo =
        "<Mac14,15> <Mac OS X;27.0.1;26A434> <com.apple.AuthKit/1 (com.apple.akd/1.0)>"
    public static let defaultUserAgent =
        "akd/1.0 CFNetwork/3896.200.31 Darwin/27.0.0"

    public enum URLs {
        public static let grandSlamLookup = URL(string: "https://gsa.apple.com/grandslam/GsService2/lookup")!
        public static let startProvisioning = URL(string: "https://gsa.apple.com/grandslam/MidService/startMachineProvisioning")!
        public static let finishProvisioning = URL(string: "https://gsa.apple.com/grandslam/MidService/finishMachineProvisioning")!
    }

    public enum Headers {
        public static let machineID       = "X-Apple-I-MD-M"
        public static let oneTimePassword = "X-Apple-I-MD"
        public static let localUserID     = "X-Apple-I-MD-LU"
        public static let routingInfo     = "X-Apple-I-MD-RINFO"
        public static let deviceID        = "X-Mme-Device-Id"
        public static let serialNumber    = "X-Apple-I-SRL-NO"
        public static let clientInfo      = "X-MMe-Client-Info"
        public static let userAgent       = "User-Agent"
        public static let clientTime      = "X-Apple-I-Client-Time"
        public static let locale          = "X-Apple-Locale"
        public static let timeZone        = "X-Apple-I-TimeZone"
    }

    public enum Libraries {
        public static let requiredNames: [String] = ["adid", "akd"]
    }
}

public struct AnisetteRequestHeaders: Sendable, Codable, Equatable, Hashable {
    public var machineID: String?
    public var oneTimePassword: String?
    public var localUserID: String?
    public var routingInfo: String?
    public var deviceID: String?
    public var serialNumber: String?
    public var clientInfo: String?
    public var userAgent: String?
    public var clientTime: String?
    public var locale: String?
    public var timeZone: String?

    public init(
        machineID: String? = nil,
        oneTimePassword: String? = nil,
        localUserID: String? = nil,
        routingInfo: String? = nil,
        deviceID: String? = nil,
        serialNumber: String? = nil,
        clientInfo: String? = nil,
        userAgent: String? = nil,
        clientTime: String? = nil,
        locale: String? = nil,
        timeZone: String? = nil
    ) {
        self.machineID = machineID
        self.oneTimePassword = oneTimePassword
        self.localUserID = localUserID
        self.routingInfo = routingInfo
        self.deviceID = deviceID
        self.serialNumber = serialNumber
        self.clientInfo = clientInfo
        self.userAgent = userAgent
        self.clientTime = clientTime
        self.locale = locale
        self.timeZone = timeZone
    }

    public func with(_ configure: (inout AnisetteRequestHeaders) -> Void) -> AnisetteRequestHeaders {
        var copy = self
        configure(&copy)
        return copy
    }
}

public enum AnisetteHeadersDTO {
    public static func toDictionary(from headers: AnisetteRequestHeaders) -> [String: String] {
        var dict: [String: String] = [:]
        if let v = headers.machineID, !v.isEmpty       { dict[AnisetteConstants.Headers.machineID] = v }
        if let v = headers.oneTimePassword, !v.isEmpty { dict[AnisetteConstants.Headers.oneTimePassword] = v }
        if let v = headers.localUserID, !v.isEmpty     { dict[AnisetteConstants.Headers.localUserID] = v }
        if let v = headers.routingInfo, !v.isEmpty     { dict[AnisetteConstants.Headers.routingInfo] = v }
        if let v = headers.deviceID, !v.isEmpty        { dict[AnisetteConstants.Headers.deviceID] = v }
        if let v = headers.serialNumber, !v.isEmpty    { dict[AnisetteConstants.Headers.serialNumber] = v }
        if let v = headers.clientInfo, !v.isEmpty      { dict[AnisetteConstants.Headers.clientInfo] = v }
        if let v = headers.userAgent, !v.isEmpty       { dict[AnisetteConstants.Headers.userAgent] = v }
        if let v = headers.clientTime, !v.isEmpty      { dict[AnisetteConstants.Headers.clientTime] = v }
        if let v = headers.locale, !v.isEmpty          { dict[AnisetteConstants.Headers.locale] = v }
        if let v = headers.timeZone, !v.isEmpty        { dict[AnisetteConstants.Headers.timeZone] = v }
        return dict
    }
}

public struct AnisetteDataResponse: Sendable, Equatable {
    public let machineID: String
    public let oneTimePassword: String
    public let routingInfo: String?
    public let localUserID: String?
    public let deviceID: String?
    public let serialNumber: String?
    public let clientInfo: String?
    public let userAgent: String?
    public let clientTime: String?
    public let locale: String?
    public let timeZone: String?

    public init(from json: [String: String]) throws {
        var lower: [String: String] = [:]
        for (k, v) in json {
            lower[k.lowercased()] = v
        }

        guard let mid = lower["x-apple-i-md-m"] ?? lower["machine_id"] ?? lower["machineid"], !mid.isEmpty,
              let otp = lower["x-apple-i-md"] ?? lower["one_time_password"] ?? lower["otp"], !otp.isEmpty else {
            throw AnisetteError.invalidAnisetteData
        }

        self.machineID = mid
        self.oneTimePassword = otp
        self.routingInfo = lower["x-apple-i-md-rinfo"] ?? lower["routing_info"]
        self.localUserID = lower["x-apple-i-md-lu"] ?? lower["local_user_id"]
        self.deviceID = lower["x-mme-device-id"] ?? lower["device_id"]
        self.serialNumber = lower["x-apple-i-srl-no"] ?? lower["serial_number"]
        self.clientInfo = lower["x-mme-client-info"] ?? lower["client_info"]
        self.userAgent = lower["user-agent"] ?? lower["user_agent"]
        self.clientTime = lower["x-apple-i-client-time"] ?? lower["client_time"]
        self.locale = lower["x-apple-locale"] ?? lower["locale"]
        self.timeZone = lower["x-apple-i-timezone"] ?? lower["time_zone"]
    }
}

public protocol AnisetteDataProvider: Sendable {
    var requiresLocalLibraries: Bool { get }

    func getAnisetteHeaders(
        libDir: String,
        provisioningDir: String,
        identifier: [UInt8],
        adiPb: [UInt8]
    ) async throws -> AnisetteDataResponse

    func startProvision(
        libDir: String,
        provisioningDir: String,
        identifier: [UInt8],
        spim: [UInt8]
    ) async throws -> (cpim: Data, session: UInt32)

    func endProvision(
        libDir: String,
        provisioningDir: String,
        identifier: [UInt8],
        session: UInt32,
        ptm: [UInt8],
        tk: [UInt8]
    ) async throws -> Data
}

public func safeTimeZoneAbbreviation(for timeZone: TimeZone, date: Date = Date()) -> String {
    if let abbr = timeZone.abbreviation(for: date), !abbr.isEmpty {
        return abbr
    }
    return "UTC"
}
