//
//  Authentication.swift
//  SideSign
//
//  Created by Magesh K on 30/08/26.
//  Copyright © 2026 SideSign. All rights reserved.
//

import Foundation
import GSACryptoKit

private enum PushedCodeState {
    @TaskLocal static var handled = false
}

// MARK: - Two-Phase Identity Model (IMPORTANT)
//
// SideSign intentionally uses a 2-phase identity split:
//
//   Phase 1 (SRP auth):
//     o = "init" / "complete" / 2FA validation
//     → MUST use the NATIVE iOS identity that provisioned `adi.pb`
//       (anisetteData.clientInfo / anisetteData.userAgent from ODA).
//       Apple binds `X-Apple-I-MD-M` to the platform used during
//       `finishMachineProvisioning`. Any mismatch (e.g. Mac UA + iOS
//       ClientInfo) → -1000 / "incorrect password".
//
//   Phase 2 (apptokens):
//     o = "apptokens" for `com.apple.gs.xcode.auth`
//     → Apple only issues Xcode auth tokens to macOS clients.
//       We fake a Mac claim via `macClaimedAnisette(from:)` which
//       swaps clientInfo + userAgent to the verified macOS pair
//       (AnisetteConstants.defaultClientInfo / defaultUserAgent).
//       This is allowed because `apptokens` does not strict-bind
//       the client claim to the adi.pb platform.
//
// Rule of thumb:
//   - Before `macClaimedAnisette` → iOS identity (Phase 1)
//   - After  `macClaimedAnisette` → Mac identity (Phase 2)
//   Never let the Mac claim leak back into Phase 1.

public extension DeveloperPortal {

    func authenticate(appleID unsanitizedAppleID: String,
                      password: String,
                      anisetteData: AnisetteData,
                      xcodeVersion: String,
                      machinePassword: String? = nil,
                      accountRepairHandler: DeveloperPortal.AccountRepairHandler = DeveloperPortal.defaultAccountRepairHandler,
                      verificationHandler: DeveloperPortal.VerificationHandler? = nil,
                      anisetteRefresher: (@Sendable () async throws -> AnisetteData)? = nil) async throws -> AuthSession
    {
        let sanitizedAppleID = unsanitizedAppleID.trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
        debugLog("[SideSign] Starting authenticate...")
        verboseLog("[SideSign] Authenticating Apple ID: \(sanitizedAppleID)")

        let clientDictionary = buildClientDictionary(anisetteData: anisetteData)

        guard let srpClient = SRPClient(),
              let publicKey = srpClient.startAuthentication()
        else {
            debugLog("[SideSign] Failed to start SRPClient / generate public key A")
            throw DeveloperPortalError.authenticationHandshakeFailed(cause: "Failed to start SRPClient / generate public key A")
        }

        verboseLog("[SideSign] SRPClient started. Generated public key A: \(publicKey.hexEncodedString())")

        // 1. Send authentication 'init' request
        let initParameters: [String: any Sendable] = [
            "A2k": publicKey,
            "cpd": clientDictionary,
            "ps": ["s2k", "s2k_fo"],
            "o": "init",
            "u": sanitizedAppleID
        ]

        debugLog("[SideSign] Sending authentication 'init' request...")
        let initResponse = try await sendAuthenticationRequest(parameters: initParameters, anisetteData: anisetteData)

        guard let c = initResponse["c"] as? String,
              let salt = initResponse["s"] as? Data,
              let iterations = initResponse["i"] as? Int,
              let serverPublicKey = initResponse["B"] as? Data
        else {
            let payload = prettyJSONString(from: initResponse)
            debugLog("[SideSign] Failed to parse authentication init response dictionary: missing c/s/i/B parameters")
            throw ServerError.badServerResponse(reason: "Auth init response missing c/s/i/B parameters", jsonPayload: payload)
        }

        verboseLog("""
        [SideSign] Received init response:
          • c: \(c)
          • sp: \(initResponse["sp"] as? String ?? "nil")
          • salt: \(salt.hexEncodedString())
          • iterations: \(iterations)
          • B: \(serverPublicKey.hexEncodedString())
        """)

        let sp = initResponse["sp"] as? String
        let isHexadecimal = (sp == "s2k_fo")

        guard let passwordData = password.data(using: .utf8),
              let digest = CryptoUtilities.sha256(passwordData) else {
            debugLog("[SideSign] Failed to compute SHA256 of password")
            throw DeveloperPortalError.authenticationHandshakeFailed(cause: "Failed to compute SHA256 of password")
        }

        let inputDigest: Data = isHexadecimal ? Data(digest.hexEncodedString().utf8) : digest
        guard let derivedPasswordKey = CryptoUtilities.pbkdf2SHA256(
            password: inputDigest,
            salt: salt,
            rounds: iterations,
            outputLength: digest.count
        ) else {
            debugLog("[SideSign] Failed to derive PBKDF2 password key")
            throw DeveloperPortalError.authenticationHandshakeFailed(cause: "Failed to derive PBKDF2 password key")
        }

        guard let verificationMessage = srpClient.processChallenge(
            username: sanitizedAppleID,
            password: derivedPasswordKey,
            salt: salt,
            serverPublicKey: serverPublicKey
        ) else {
            debugLog("[SideSign] SRP challenge processing failed")
            throw DeveloperPortalError.authenticationHandshakeFailed(cause: "SRP challenge processing failed")
        }

        debugLog("[SideSign] Initiating SRP authentication step 2 (complete)...")
        verboseLog("[SideSign] Generated verification message M1: \(verificationMessage.hexEncodedString())")

        // 2. Send authentication 'complete' request
        let completeParameters: [String: any Sendable] = [
            "c": c,
            "cpd": clientDictionary,
            "M1": verificationMessage,
            "o": "complete",
            "u": sanitizedAppleID
        ]

        let completeResponseDictionary = try await sendAuthenticationRequest(parameters: completeParameters, anisetteData: anisetteData)
        debugLog("[SideSign] SRP complete step finished.")

        guard let encryptedData = completeResponseDictionary["spd"] as? Data else {
            let payload = prettyJSONString(from: completeResponseDictionary)
            debugLog("[SideSign] Missing encrypted data 'spd' in auth complete response: \(payload)")
            throw ServerError.missingKey(key: "spd", jsonPayload: payload)
        }

        guard let serverVerificationMessage = completeResponseDictionary["M2"] as? Data else {
            let payload = prettyJSONString(from: completeResponseDictionary)
            debugLog("[SideSign] Missing server verification message 'M2' in auth complete response: \(payload)")
            throw ServerError.missingKey(key: "M2", jsonPayload: payload)
        }

        verboseLog("""
        [SideSign] Received SPD payload:
          • Encrypted SPD bytes: \(encryptedData.count)
          • M2: \(serverVerificationMessage.hexEncodedString())
        """)

        guard srpClient.verifyServerProof(serverVerificationMessage) else {
            debugLog("[SideSign] Server M2 verification message validation failed")
            throw DeveloperPortalError.authenticationHandshakeFailed(cause: "Server verification proof (M2) mismatch")
        }

        guard let sharedSecret = srpClient.sessionKey() else {
            debugLog("[SideSign] Failed to obtain session key from SRPClient")
            throw DeveloperPortalError.authenticationHandshakeFailed(cause: "Missing session key")
        }

        guard let spdKey = CryptoUtilities.hmacSHA256(key: sharedSecret, strings: ["extra data key:"]),
              let spdIV = CryptoUtilities.hmacSHA256(key: sharedSecret, strings: ["extra data iv:"]),
              let decryptedData = CryptoUtilities.aesCBCDecrypt(key: spdKey, iv: spdIV, ciphertext: encryptedData)
        else {
            debugLog("[SideSign] Decryption of SPD payload failed")
            throw DeveloperPortalError.authenticationHandshakeFailed(cause: "Failed to AES-CBC decrypt SPD payload")
        }

        guard let decryptedDictionary = parsePlistOrJSON(decryptedData) else {
            let rawDecrypted = prettyJSONString(from: decryptedData)
            debugLog("[SideSign] Decrypted payload format is invalid (neither Plist nor JSON)")
            throw ServerError.invalidResponseFormat(rawPayload: rawDecrypted)
        }

        let adsid = decryptedDictionary["adsid"] as? String
        let dsidString = (decryptedDictionary["dsid"] as? CustomStringConvertible)?.description
        guard let dsid = adsid ?? dsidString else {
            let jsonStr = prettyJSONString(from: decryptedDictionary)
            debugLog("[SideSign] Decrypted dictionary missing adsid/dsid")
            throw ServerError.missingKey(key: "adsid", jsonPayload: jsonStr)
        }

        let gsIdmsToken = decryptedDictionary["GsIdmsToken"] as? String
        let rawIdmsToken = decryptedDictionary["idmsToken"] as? String
        guard let idmsToken = gsIdmsToken ?? rawIdmsToken else {
            let jsonStr = prettyJSONString(from: decryptedDictionary)
            debugLog("[SideSign] Decrypted dictionary missing GsIdmsToken/idmsToken")
            throw ServerError.missingKey(key: "GsIdmsToken", jsonPayload: jsonStr)
        }

        verboseLog("[SideSign] Parse complete. dsid: \(dsid), token: \(idmsToken)")

        // 2FA auth type
        let statusDictionary = completeResponseDictionary["Status"] as? [String: any Sendable]
        let authType = (statusDictionary?["au"] as? String)
           ?? (completeResponseDictionary["au"] as? String)
           ?? ((statusDictionary?["hsc"] as? Int) == 409 ? "pushedCode" : nil)
        verboseLog("[SideSign] Authentication status type: \(authType ?? "nil")")

        let twoFactorAuthContext = TwoFactorAuthContext(
            dsid: dsid,
            idmsToken: idmsToken,
            anisetteData: anisetteData,
            xcodeVersion: xcodeVersion
        )

        switch authType {
            case "trustedDeviceSecondaryAuth", "trustedDevice", "secondaryAuth", "sms", "voice", "phone", "pushedCode":
                let pushedCode = authType == "pushedCode"
                guard !pushedCode || !PushedCodeState.handled else {
                    throw DeveloperPortalError.requiresTwoFactorAuthentication
                }
                let isTrustedDevice = pushedCode || authType == "trustedDeviceSecondaryAuth" || authType == "trustedDevice"
                try await handle2FARequest(
                    isTrustedDevice: isTrustedDevice,
                    completeResponseDictionary: completeResponseDictionary,
                    statusDictionary: statusDictionary,
                    context: twoFactorAuthContext,
                    verificationHandler: verificationHandler,
                    codeAlreadySent: pushedCode
                )
                // Allow Apple GSA session trust state to propagate after 2FA validation
                try? await Task.sleep(nanoseconds: 1_000_000_000)
                let refreshedAnisette = (try? await anisetteRefresher?()) ?? anisetteData
                return try await PushedCodeState.$handled.withValue(PushedCodeState.handled || pushedCode) {
                    try await authenticate(
                        appleID: unsanitizedAppleID,
                        password: password,
                        anisetteData: refreshedAnisette,
                        xcodeVersion: xcodeVersion,
                        machinePassword: machinePassword,
                        accountRepairHandler: accountRepairHandler,
                        verificationHandler: verificationHandler,
                        anisetteRefresher: anisetteRefresher
                    )
                }

            case "repair":
                let directRepairURL = completeResponseDictionary["repairUrl"] as? String
                let directURL = completeResponseDictionary["url"] as? String
                let statusURL = (statusDictionary?["url"] as? String)
                let repairURLString = directRepairURL ?? directURL ?? statusURL
                let repairURL = repairURLString.flatMap { URL(string: $0) } ?? Constants.URLs.developerAccount

                let rawMessage = (statusDictionary?["em"] as? String)?.trimmingCharacters(in: .whitespacesAndNewlines)

                let message: String
                if let rawMessage, !rawMessage.isEmpty {
                    message = rawMessage
                } else {
                    message = Constants.defaultAccountRepairMessage
                }

                debugLog("[SideSign] Account repair required: \(message) (url: \(repairURL.absoluteString)). Prompting accountRepairHandler...")
                let decision = try await accountRepairHandler(repairURL, message)

                if decision == .cancel {
                    debugLog("[SideSign] Account repair cancelled by caller.")
                    throw DeveloperPortalError.accountRepairRequired(url: repairURL, message: message)
                }

                debugLog("[SideSign] Account repair acknowledged by caller. Continuing to fetch app tokens...")

            default:
                break
        }

        guard let sessionKey = decryptedDictionary["sk"] as? Data else {
            debugLog("[SideSign] Decrypted dictionary missing 'sk' key for apptokens")
            throw ServerError.missingKey(key: "sk", jsonPayload: prettyJSONString(from: decryptedDictionary))
        }

        guard let c = decryptedDictionary["c"] as? Data else {
            debugLog("[SideSign] Decrypted dictionary missing 'c' key for apptokens")
            throw ServerError.missingKey(key: "c", jsonPayload: prettyJSONString(from: decryptedDictionary))
        }

        let petToken = Self.extractPETToken(from: decryptedDictionary)
        let app = customHeaders.grandSlam.authApp

        // PHASE 2 START: swap iOS identity → macOS claim for apptokens endpoint.
        // `apptokens` for com.apple.gs.xcode.auth only issues to macOS clients.
        // This is the ONLY place where we intentionally violate the native iOS identity.
        let rawTokenAnisette = (try? await anisetteRefresher?()) ?? anisetteData
        let tokenAnisette = (app == Constants.GrandSlam.authApp) ? macClaimedAnisette(from: rawTokenAnisette) : rawTokenAnisette
        if tokenAnisette.clientInfo != rawTokenAnisette.clientInfo {
            debugLog("[SideSign] 2-Phase Split: switching apptokens/developer-portal client claim from \(rawTokenAnisette.clientInfo) to \(tokenAnisette.clientInfo)")
        }
        // PHASE 2 END

        let fetchedToken = try await requestAppToken(
            app: app,
            dsid: dsid,
            tokenCookie: c,
            sessionKey: sessionKey,
            idmsToken: idmsToken,
            anisetteData: tokenAnisette,
            xcodeVersion: xcodeVersion,
            context: twoFactorAuthContext,
            verificationHandler: verificationHandler
        )
        let session = Session(
            dsid: dsid,
            authToken: fetchedToken.token,
            anisetteData: tokenAnisette,
            xcodeVersion: xcodeVersion,
            machinePassword: machinePassword,
            creationDate: fetchedToken.creationDate,
            expirationDate: fetchedToken.expirationDate,
            timeToLive: fetchedToken.timeToLive,
            idmsToken: idmsToken,
            petToken: petToken,
            sessionKey: sessionKey,
            tokenCookie: c
        )
        let account = try await fetchAccount(session: session)
        return AuthSession(account: account, session: session)
    }

    /// Exchanges the retained GrandSlam `idmsToken` (or `petToken`) + `sessionKey` (`sk`) +
    /// `tokenCookie` (`c`) for a fresh `com.apple.gs.xcode.auth` token without repeating SRP or 2FA.
    func refreshAuthToken(
        session currentSession: Session,
        anisetteData: AnisetteData? = nil,
        verificationHandler: DeveloperPortal.VerificationHandler? = nil
    ) async throws -> Session {
        guard let sessionKey = currentSession.sessionKey, !sessionKey.isEmpty,
              let tokenCookie = currentSession.tokenCookie, !tokenCookie.isEmpty else {
            throw DeveloperPortalError.authenticationHandshakeFailed(cause: "Session is missing renewal credentials (sk/c)")
        }

        var candidateTokens: [String] = []
        if let idms = currentSession.idmsToken, !idms.isEmpty {
            candidateTokens.append(idms)
        }
        if let pet = currentSession.petToken, !pet.isEmpty, !candidateTokens.contains(pet) {
            candidateTokens.append(pet)
        }
        guard !candidateTokens.isEmpty else {
            throw DeveloperPortalError.authenticationHandshakeFailed(cause: "Session is missing idmsToken/petToken")
        }

        let app = customHeaders.grandSlam.authApp
        let baseAnisette = anisetteData ?? currentSession.anisetteData

        // Phase 2 only: apptokens endpoint requires macOS claim (same as in authenticate()).
        let tokenAnisette = (app == Constants.GrandSlam.authApp) ? macClaimedAnisette(from: baseAnisette) : baseAnisette

        var lastError: Error?
        for (index, candidateToken) in candidateTokens.enumerated() {
            let context = TwoFactorAuthContext(
                dsid: currentSession.dsid,
                idmsToken: candidateToken,
                anisetteData: baseAnisette,
                xcodeVersion: currentSession.xcodeVersion
            )
            do {
                let fetchedToken = try await requestAppToken(
                    app: app,
                    dsid: currentSession.dsid,
                    tokenCookie: tokenCookie,
                    sessionKey: sessionKey,
                    idmsToken: candidateToken,
                    anisetteData: tokenAnisette,
                    xcodeVersion: currentSession.xcodeVersion,
                    context: context,
                    verificationHandler: verificationHandler
                )
                return Session(
                    dsid: currentSession.dsid,
                    authToken: fetchedToken.token,
                    anisetteData: tokenAnisette,
                    xcodeVersion: currentSession.xcodeVersion,
                    machinePassword: currentSession.machinePassword,
                    creationDate: fetchedToken.creationDate,
                    expirationDate: fetchedToken.expirationDate,
                    timeToLive: fetchedToken.timeToLive,
                    idmsToken: currentSession.idmsToken,
                    petToken: currentSession.petToken,
                    sessionKey: sessionKey,
                    tokenCookie: tokenCookie
                )
            } catch DeveloperPortalError.userCancelled {
                throw DeveloperPortalError.userCancelled
            } catch {
                lastError = error
                debugLog("[SideSign] refreshAuthToken candidate [\(index + 1)/\(candidateTokens.count)] failed: \(error.localizedDescription)")
            }
        }

        throw lastError ?? DeveloperPortalError.authenticationHandshakeFailed(cause: "Failed to renew GrandSlam app token")
    }

    static func isSessionExpiredError(_ error: Error) -> Bool {
        if case ServerError.underlyingError(let code, let message) = error {
            if code == 1100 { return true }
            let lower = message.lowercased()
            if lower.contains("session has expired") || lower.contains("session expired") {
                return true
            }
        }
        let nsError = error as NSError
        if nsError.code == 1100 {
            return true
        }
        let lowerDesc = error.localizedDescription.lowercased()
        return lowerDesc.contains("session has expired") || lowerDesc.contains("session expired")
    }

    private func requestAppToken(
        app: String,
        dsid: String,
        tokenCookie: Data,
        sessionKey: Data,
        idmsToken: String,
        anisetteData: AnisetteData,
        xcodeVersion: String,
        context: TwoFactorAuthContext,
        verificationHandler: VerificationHandler?
    ) async throws -> FetchedAuthToken {
        guard let checksum = CryptoUtilities.hmacSHA256(key: sessionKey, strings: ["apptokens", dsid, app]) else {
            debugLog("[SideSign] Failed to compute apptokens checksum")
            throw DeveloperPortalError.authenticationHandshakeFailed(cause: "Failed to compute apptokens checksum")
        }

        let appTokensParameters: [String: any Sendable] = [
            "app": [app],
            "c": tokenCookie,
            "checksum": checksum,
            "cpd": buildClientDictionary(anisetteData: anisetteData),
            "o": "apptokens",
            "t": idmsToken,
            "u": dsid
        ]

        return try await fetchAuthToken(
            app: app,
            parameters: appTokensParameters,
            sessionKey: sessionKey,
            anisetteData: anisetteData,
            xcodeVersion: xcodeVersion,
            context: context,
            verificationHandler: verificationHandler
        )
    }

    internal static func extractPETToken(from decryptedDictionary: [String: any Sendable]) -> String? {
        if let tokenMap = decryptedDictionary["t"] as? [String: any Sendable] {
            if let petDict = tokenMap["com.apple.gs.idms.pet"] as? [String: any Sendable],
               let pet = petDict["token"] as? String, !pet.isEmpty {
                return pet
            }
            if let pet = tokenMap["com.apple.gs.idms.pet"] as? String, !pet.isEmpty {
                return pet
            }
        }
        if let pet = decryptedDictionary["pet"] as? String, !pet.isEmpty {
            return pet
        }
        return nil
    }

    internal func sanitizeHTTPHeaderValue(_ value: String) -> String {
        value
            .components(separatedBy: .newlines)
            .map { $0.trimmingCharacters(in: .whitespaces) }
            .filter { !$0.isEmpty }
            .joined(separator: " ")
    }

    internal func developerPortalClientInfo(from raw: String) -> String {
        let sanitized = sanitizeHTTPHeaderValue(raw)
        let isMacClaim = sanitized.contains("<Mac") || sanitized.contains("Mac OS X;")
        if !isMacClaim {
            return AnisetteConstants.defaultClientInfo
        }
        if sanitized.contains("<macOS;") {
            return sanitized.replacingOccurrences(of: "<macOS;", with: "<Mac OS X;")
        }
        return sanitized
    }

    /// Never call this for SRP init/complete/2FA — those must keep the native iOS identity.
    private func macClaimedAnisette(from base: AnisetteData) -> AnisetteData {
        let sanitized = sanitizeHTTPHeaderValue(base.clientInfo)
        let isMacClaim = sanitized.contains("<Mac") || sanitized.contains("Mac OS X;")
        let normalizedClientInfo: String
        let normalizedUserAgent: String
        if !isMacClaim {
            normalizedClientInfo = AnisetteConstants.defaultClientInfo
            normalizedUserAgent = AnisetteConstants.defaultUserAgent
        } else if sanitized.contains("<macOS;") {
            normalizedClientInfo = sanitized.replacingOccurrences(of: "<macOS;", with: "<Mac OS X;")
            normalizedUserAgent = sanitizeHTTPHeaderValue(base.userAgent)
        } else if sanitized != base.clientInfo {
            normalizedClientInfo = sanitized
            normalizedUserAgent = sanitizeHTTPHeaderValue(base.userAgent)
        } else {
            return base
        }
        return AnisetteData(
            machineID: base.machineID,
            oneTimePassword: base.oneTimePassword,
            localUserID: base.localUserID,
            routingInfo: base.routingInfo,
            deviceID: base.deviceID,
            serialNumber: base.serialNumber,
            clientInfo: normalizedClientInfo,
            userAgent: normalizedUserAgent,
            clientTime: base.clientTime,
            locale: base.locale,
            timeZone: base.timeZone
        )
    }

    private func buildClientDictionary(anisetteData: AnisetteData) -> [String: any Sendable] {
        /// Apple GrandSlam GsService2 expects X-Apple-I-MD-RINFO inside cpd as an integer (<integer>),
        let trimmedRinfo = anisetteData.routingInfo.trimmingCharacters(in: .whitespacesAndNewlines)
        let rinfoValue: any Sendable = Int64(trimmedRinfo) ?? anisetteData.routingInfo
        let safeClientInfo = sanitizeHTTPHeaderValue(anisetteData.clientInfo)
        return [
            "bootstrap": true,
            "icscrec": true,
            "pbe": false,
            "prkgen": true,
            "svct": customHeaders.grandSlam.service,
            "loc": anisetteData.locale,
            "X-Apple-Locale": anisetteData.locale,
            "X-Apple-I-Locale": anisetteData.locale,
            "X-Apple-I-MD": anisetteData.oneTimePassword,
            "X-Apple-I-MD-M": anisetteData.machineID,
            "X-Mme-Device-Id": anisetteData.deviceID,
            "X-Apple-I-MD-LU": anisetteData.localUserID,
            "X-Apple-I-MD-RINFO": rinfoValue,
            "X-Apple-I-SRL-NO": anisetteData.serialNumber,
            "X-Apple-I-Client-Time": anisetteData.clientTime,
            "X-Apple-I-TimeZone": anisetteData.timeZone,
            "X-MMe-Client-Info": safeClientInfo
        ]
    }

    func sendAuthenticationRequest(
        parameters requestParameters: [String: any Sendable],
        anisetteData: AnisetteData,
        xcodeVersion: String? = nil
    ) async throws -> [String: any Sendable] {
        let requestURL = Constants.URLs.grandSlamAuth
        let h = customHeaders

        let parameters: [String: any Sendable] = [
            "Header": ["Version": h.grandSlam.headerVersion],
            "Request": requestParameters
        ]

        let plistData = try PropertyListSerialization.data(fromPropertyList: parameters, format: .xml, options: 0)

        var request = URLRequest(url: requestURL)
        request.httpMethod = "POST"
        request.httpBody = plistData

        let isAppTokens = (requestParameters["o"] as? String) == "apptokens"

       // imma tired of this don't make me cry
        let sanitizedUA = sanitizeHTTPHeaderValue(anisetteData.userAgent)
        let gsUserAgent: String = !sanitizedUA.isEmpty ? sanitizedUA : AnisetteConstants.defaultUserAgent

        var headers: [String: String] = [
            "Content-Type": "text/xml",
            "Accept": "text/x-xml-plist",
            "X-MMe-Client-Info": sanitizeHTTPHeaderValue(anisetteData.clientInfo),
            "X-Apple-I-MD-M": anisetteData.machineID,
            "X-Mme-Device-Id": anisetteData.deviceID,
            "User-Agent": gsUserAgent,
            "Connection": "close"
        ]
        if isAppTokens {
            headers["X-Apple-App-Info"] = h.grandSlam.authApp
            headers["X-Xcode-Version"] = xcodeVersion ?? "27.0 (27A5218g)"
        }
        headers.forEach { request.setValue($1, forHTTPHeaderField: $0) }

        if let allHeaders = request.allHTTPHeaderFields {
            verboseLog("[SideSign] sendAuthenticationRequest HTTP headers: \(prettyJSONString(from: sanitizeHeadersForLogging(allHeaders)))")
        }
        if let cpd = requestParameters["cpd"] as? [String: any Sendable] {
            verboseLog("[SideSign] sendAuthenticationRequest cpd (o=\(requestParameters["o"] ?? "?")): \(prettyJSONString(from: cpd))")
        }

        let (data, response): (Data, URLResponse)
        do {
            (data, response) = try await session.data(for: request)
        } catch {
            debugLog("[SideSign] sendAuthenticationRequest network error: \(error)")
            throw error
        }

        let httpResponse = response as? HTTPURLResponse
        let statusCode = httpResponse?.statusCode ?? 0

        guard !data.isEmpty else {
            debugLog("[SideSign] Auth endpoint returned 0 bytes (HTTP \(statusCode))")
            throw ServerError.badServerResponse(reason: "Auth endpoint returned empty response (0 bytes)", jsonPayload: "0 bytes")
        }

        guard let responseDictionary = parsePlistOrJSON(data) else {
            let rawStr = String(data: data, encoding: .utf8) ?? data.hexEncodedString()
            debugLog("[SideSign] Auth endpoint returned invalid response format: \(rawStr)")
            throw ServerError.invalidResponseFormat(rawPayload: rawStr)
        }

        let dictionary = (responseDictionary["Response"] as? [String: any Sendable]) ?? responseDictionary
        guard let status = dictionary["Status"] as? [String: any Sendable] else {
            let rawStr = prettyJSONString(from: responseDictionary)
            debugLog("[SideSign] Auth endpoint response missing 'Status': \(rawStr)")
            throw ServerError.missingKey(key: "Status", jsonPayload: rawStr)
        }

        let errorCode = status["ec"] as? Int ?? 0
        if errorCode != 0 {
            let errorDesc = status["em"] as? String
            debugLog("[SideSign] Auth endpoint returned error code \(errorCode): \(errorDesc ?? "No error message")")
            verboseLog("[SideSign] Auth endpoint error Status dict: \(prettyJSONString(from: status))")
            switch errorCode {
            case GrandSlamAuthErrorCodes.incorrectCredentials:
                throw DeveloperPortalError.incorrectCredentials(cause: errorDesc)
            case GrandSlamAuthErrorCodes.appSpecificPasswordRequired,
                 GrandSlamAuthErrorCodes.appSpecificPasswordRequiredFallback:
                throw DeveloperPortalError.appSpecificPasswordRequired(cause: errorDesc)
            case GrandSlamAuthErrorCodes.incorrectVerificationCode:
                throw DeveloperPortalError.incorrectVerificationCode(cause: errorDesc)
            case GrandSlamAuthErrorCodes.stepUpVerificationRequired:
                throw DeveloperPortalError.stepUpTwoFactorRequired(cause: errorDesc)
            default:
                throw ServerError.underlyingError(code: errorCode, message: errorDesc ?? "Authentication failed")
            }
        }

        return dictionary
    }

    private struct FetchedAuthToken {
        let token: String
        let creationDate: Date
        let expirationDate: Date?
        let timeToLive: TimeInterval?
    }

    private func fetchAuthToken(
        app: String,
        parameters: [String: any Sendable],
        sessionKey: Data,
        anisetteData: AnisetteData,
        xcodeVersion: String,
        context: TwoFactorAuthContext,
        verificationHandler: VerificationHandler?
    ) async throws -> FetchedAuthToken {
        var responseDictionary: [String: any Sendable]
        do {
            responseDictionary = try await sendAuthenticationRequest(parameters: parameters, anisetteData: anisetteData, xcodeVersion: xcodeVersion)
        } catch DeveloperPortalError.stepUpTwoFactorRequired(let cause) {
            guard let verificationHandler else {
                debugLog("[SideSign] Step-up 2FA (-22411) required but no verificationHandler provided")
                throw DeveloperPortalError.requiresTwoFactorAuthentication
            }

            debugLog("[SideSign] Step-up 2FA (-22411) triggered: \(cause ?? ""). Prompting user for 6-digit trusted device code...")
            var currentRequest: TwoFactorRequest = .trustedDevice(error: nil)
            var stepUpSuccess = false

            for attempt in 1...3 {
                let response = try await verificationHandler(currentRequest)
                switch response {
                case .verificationCode(let code):
                    debugLog("[SideSign] Submitting step-up 2FA code (attempt \(attempt))...")
                    let result = try await validateTrustedDevice2FACode(code: code, context: context)
                    switch result {
                    case .success:
                        debugLog("[SideSign] Step-up 2FA code verified successfully with Apple!")
                        stepUpSuccess = true
                    case .retry(let message):
                        debugLog("[SideSign] Step-up 2FA code rejected by Apple: \(message). Prompting retry...")
                        currentRequest = .trustedDevice(error: message)
                    }
                case .cancel:
                    debugLog("[SideSign] User cancelled step-up 2FA.")
                    throw DeveloperPortalError.userCancelled
                default:
                    debugLog("[SideSign] Unsupported 2FA response during step-up: \(response)")
                    throw DeveloperPortalError.invalid2FAResponse(cause: "Unsupported 2FA response")
                }

                if stepUpSuccess {
                    break
                }
            }

            guard stepUpSuccess else {
                throw DeveloperPortalError.incorrectVerificationCode(cause: "Failed to verify 2FA code after 3 attempts.")
            }

            // Allow Apple session state to propagate across GSA endpoints
            try? await Task.sleep(nanoseconds: 1_000_000_000)

            debugLog("[SideSign] Retrying apptokens request after step-up 2FA...")
            responseDictionary = try await sendAuthenticationRequest(parameters: parameters, anisetteData: anisetteData, xcodeVersion: xcodeVersion)
        }

        guard let encryptedToken = responseDictionary["et"] as? Data else {
            let payload = prettyJSONString(from: responseDictionary)
            debugLog("[SideSign] fetchAuthToken missing 'et' key in response")
            throw ServerError.missingKey(key: "et", jsonPayload: payload)
        }

        guard encryptedToken.count > 35 else {
            debugLog("[SideSign] Encrypted token payload is too short (length: \(encryptedToken.count))")
            throw DeveloperPortalError.authenticationHandshakeFailed(cause: "Encrypted token payload is too short (\(encryptedToken.count) bytes)")
        }

        let aad = Data(encryptedToken[..<3])
        let nonce = Data(encryptedToken[3..<19])
        let ciphertext = Data(encryptedToken[19..<(encryptedToken.count - 16)])
        let tag = Data(encryptedToken[(encryptedToken.count - 16)...])

        guard let token = CryptoUtilities.aesGCMDecrypt(key: sessionKey, nonce: nonce, aad: aad, ciphertext: ciphertext, tag: tag) else {
            debugLog("[SideSign] Failed to AES-GCM decrypt auth token")
            throw DeveloperPortalError.authenticationHandshakeFailed(cause: "Failed to AES-GCM decrypt auth token")
        }

        guard let tokensDictionary = parsePlistOrJSON(token) else {
            let rawStr = prettyJSONString(from: token)
            debugLog("[SideSign] Failed to parse decrypted token dictionary")
            throw ServerError.invalidResponseFormat(rawPayload: rawStr)
        }

        guard let appTokens = tokensDictionary["t"] as? [String: any Sendable],
              let tokens = appTokens[app] as? [String: any Sendable],
              let authToken = tokens["token"] as? String
        else {
            let payload = prettyJSONString(from: tokensDictionary)
            debugLog("[SideSign] Decrypted tokens missing t/\(app)/token")
            throw ServerError.missingKey(key: "t/\(app)/token", jsonPayload: payload)
        }

        verboseLog("[SideSign] Decrypted GrandSlam response: \(prettyJSONString(from: sanitizeTokens(tokensDictionary)))")

        let now = Date()
        let (expirationDate, timeToLive) = Self.extractTokenExpiry(from: tokens, now: now)

        let ttlDesc: String
        if let ttl = timeToLive {
            let days = Int(ttl / 86400)
            let hours = Int((ttl.truncatingRemainder(dividingBy: 86400)) / 3600)
            ttlDesc = "\(days)d \(hours)h (\(Int(ttl))s)"
        } else {
            ttlDesc = "unspecified"
        }

        let expiryDesc = expirationDate.map { ISO8601DateFormatter().string(from: $0) } ?? "unspecified"
        debugLog("[SideSign] Successfully obtained auth token for app: \(app) (TTL: \(ttlDesc), Expiry: \(expiryDesc))")
        return FetchedAuthToken(token: authToken, creationDate: now, expirationDate: expirationDate, timeToLive: timeToLive)
    }

    internal static func extractTokenExpiry(
        from tokens: [String: any Sendable],
        now: Date = Date()
    ) -> (expirationDate: Date?, timeToLive: TimeInterval?) {
        func numericValue(_ raw: Any?) -> Double? {
            if let d = raw as? Double { return d }
            if let i = raw as? Int { return Double(i) }
            if let n = raw as? NSNumber { return n.doubleValue }
            if let s = raw as? String, let d = Double(s.trimmingCharacters(in: .whitespacesAndNewlines)) { return d }
            return nil
        }

        func dateValue(_ raw: Any?) -> Date? {
            if let date = raw as? Date { return date }
            if let str = raw as? String, let parsed = ISO8601DateFormatter().date(from: str) { return parsed }
            if let num = numericValue(raw), num > 1_000_000_000 {
                let seconds = num > 1_000_000_000_000 ? (num / 1000.0) : num
                return Date(timeIntervalSince1970: seconds)
            }
            return nil
        }

        if let parsed = dateValue(tokens["expiry"]) ?? dateValue(tokens["expiry-date"]) {
            return (parsed, parsed.timeIntervalSince(now))
        }
        if let duration = numericValue(tokens["duration"]) ?? numericValue(tokens["ttl"]), duration > 0 {
            return (now.addingTimeInterval(duration), duration)
        }
        return (nil, nil)
    }

    private func parseTrustedPhoneNumbers(from dict: [String: any Sendable]?) -> [TrustedPhoneNumber] {
        var results: [TrustedPhoneNumber] = []
        let list = (dict?["trustedPhoneNumbers"] as? [[String: any Sendable]])
                ?? (dict?["phoneNumbers"] as? [[String: any Sendable]])
                ?? []
        for item in list {
            if let id = (item["id"] as? CustomStringConvertible)?.description.trimmingCharacters(in: .whitespacesAndNewlines), !id.isEmpty {
                let num = (item["numberWithDialCode"] as? String)
                        ?? (item["obfuscatedNumber"] as? String)
                        ?? (item["lastTwoDigits"] as? String).map { "••\($0)" }
                        ?? "Phone \(id)"
                results.append(TrustedPhoneNumber(id: id, number: num))
            }
        }
        if results.isEmpty, let single = dict?["phoneNumber"] as? [String: any Sendable],
           let id = (single["id"] as? CustomStringConvertible)?.description.trimmingCharacters(in: .whitespacesAndNewlines), !id.isEmpty {
            let num = (single["numberWithDialCode"] as? String)
                    ?? (single["obfuscatedNumber"] as? String)
                    ?? (single["lastTwoDigits"] as? String).map { "••\($0)" }
                    ?? "Phone \(id)"
            results.append(TrustedPhoneNumber(id: id, number: num))
        }
        return results
    }

    private func parseXMLUIAlertMessage(from data: Data) -> (title: String?, message: String?) {
        guard let str = String(data: data, encoding: .utf8) else { return (nil, nil) }
        if str.contains("<pinView") {
            return (nil, nil)
        }
        guard let alertTagRange = str.range(of: #"<alert(?![^>]*\bid=)[^>]*>"#, options: .regularExpression) else {
            return (nil, nil)
        }
        let alertTag = String(str[alertTagRange])
        var title: String?
        var message: String?
        if let titleRange = alertTag.range(of: #"(?<=title=")[^"]+"#, options: .regularExpression) {
            title = String(alertTag[titleRange])
        }
        if let msgRange = alertTag.range(of: #"(?<=message=")[^"]+"#, options: .regularExpression) {
            message = String(alertTag[msgRange])
        }
        return (title, message)
    }

    private func parseXMLUIServerInfo(from data: Data) -> (phoneID: String?, mode: String?) {
        guard let str = String(data: data, encoding: .utf8) else { return (nil, nil) }
        guard let range = str.range(of: #"<serverInfo[^>]*>"#, options: .regularExpression) else { return (nil, nil) }
        let tag = String(str[range])
        var phoneID: String?
        var mode: String?
        if let idRange = tag.range(of: #"(?<=phoneNumber\.id=")[^"]+"#, options: .regularExpression) {
            phoneID = String(tag[idRange])
        }
        if let modeRange = tag.range(of: #"(?<=mode=")[^"]+"#, options: .regularExpression) {
            mode = String(tag[modeRange])
        }
        return (phoneID, mode)
    }

    private func throwIfXMLUIErrorAlert(in data: Data, statusCode: Int, actionName: String) throws {
        let (xmluiTitle, xmluiMessage) = parseXMLUIAlertMessage(from: data)
        if xmluiTitle != nil || xmluiMessage != nil {
            let alertMsg = [xmluiTitle, xmluiMessage]
                .compactMap { $0?.trimmingCharacters(in: .whitespacesAndNewlines) }
                .filter { !$0.isEmpty }
                .joined(separator: ": ")
            debugLog("[SideSign] \(actionName) alert from Apple (HTTP \(statusCode)): \(alertMsg)")
            throw DeveloperPortalError.invalid2FAResponse(cause: xmluiMessage ?? alertMsg)
        }
    }

    private func parseXMLUIObfuscatedNumber(from data: Data) -> String? {
        guard let str = String(data: data, encoding: .utf8) else { return nil }
        let patterns = [
            #"(?:to|at)\s+([+•\d\s\(\)-]{4,25})[.\s<]"#,
            #"([+•\d\s\(\)-]*[•]+[+•\d\s\(\)-]*)"#
        ]
        for pattern in patterns {
            if let matchRange = str.range(of: pattern, options: .regularExpression) {
                let matched = String(str[matchRange])
                    .replacingOccurrences(of: "to ", with: "")
                    .replacingOccurrences(of: "at ", with: "")
                    .trimmingCharacters(in: CharacterSet(charactersIn: ". <\n\r\t"))
                if matched.contains("•") && matched.count >= 3 {
                    return matched
                }
            }
        }
        return nil
    }

    private struct TwoFactorAuthContext {
        let dsid: String
        let idmsToken: String
        let anisetteData: AnisetteData
        let xcodeVersion: String
    }

    private struct TwoFactorAuthPhoneCodeResponse {
        let phoneID: String
        let activeMode: String
        let phoneNumbers: [TrustedPhoneNumber]
        let statusCode: Int
    }

    private enum TwoFactorAuthChannel {
        case trustedDevice
        case sms(phoneID: String)
        case voice(phoneID: String)
    }

    private enum TwoFactorAuthValidationResult {
        case success
        case retry(message: String)
    }

    private func handle2FARequest(isTrustedDevice: Bool,
                            completeResponseDictionary: [String: any Sendable],
                            statusDictionary: [String: any Sendable]?,
                            context: TwoFactorAuthContext,
                            verificationHandler: VerificationHandler?,
                            codeAlreadySent: Bool = false) async throws
    {
        guard let verificationHandler else {
            debugLog("[SideSign] 2FA required but no verificationHandler provided")
            throw DeveloperPortalError.requiresTwoFactorAuthentication
        }

        var phoneNumbers = parseTrustedPhoneNumbers(from: completeResponseDictionary)
        if phoneNumbers.isEmpty, let statusDictionary {
            phoneNumbers = parseTrustedPhoneNumbers(from: statusDictionary)
        }

        let preferredMode: TwoFactorDeliveryMode = isTrustedDevice ? .trustedDevice : .sms

        var currentRequest: TwoFactorRequest = codeAlreadySent
            ? .trustedDevice(error: nil)
            : .selectDeliveryMethod(preferredMode: preferredMode, phoneNumbers: phoneNumbers)
        var activeChannel: TwoFactorAuthChannel? = codeAlreadySent ? .trustedDevice : nil

        while true {
            debugLog("[SideSign] Prompting user with 2FA request (\(currentRequest))...")
            let response = try await verificationHandler(currentRequest)

            switch response {
                case .requestTrustedDevice:
                    try await sendTrustedDevice2FACodeRequest(context: context)
                    activeChannel = .trustedDevice
                    currentRequest = .trustedDevice(error: nil)

                case .requestSMS(let targetPhoneID):
                    let result = try await sendPhone2FACodeRequest(mode: "sms", phoneID: targetPhoneID, knownPhoneNumbers: phoneNumbers, context: context)
                    phoneNumbers = result.phoneNumbers
                    activeChannel = .sms(phoneID: result.phoneID)
                    currentRequest = .sms(phoneNumbers: phoneNumbers, activeID: result.phoneID, error: nil)

                case .requestVoice(let targetPhoneID):
                    let result = try await sendPhone2FACodeRequest(mode: "voice", phoneID: targetPhoneID, knownPhoneNumbers: phoneNumbers, context: context)
                    phoneNumbers = result.phoneNumbers
                    activeChannel = .voice(phoneID: result.phoneID)
                    currentRequest = .voice(phoneNumbers: phoneNumbers, activeID: result.phoneID, error: nil)

                case .verificationCode(let code):
                    guard let channel = activeChannel else {
                        debugLog("[SideSign] Unexpected verification code returned before delivery method was selected.")
                        throw DeveloperPortalError.authenticationHandshakeFailed(cause: "Unexpected verification code returned before a delivery method was selected.")
                    }

                    let result: TwoFactorAuthValidationResult
                    switch channel {
                        case .trustedDevice:
                            result = try await validateTrustedDevice2FACode(code: code, context: context)
                        case .sms(let phoneID):
                            result = try await validatePhone2FACode(code: code, phoneID: phoneID, mode: "sms", context: context)
                        case .voice(let phoneID):
                            result = try await validatePhone2FACode(code: code, phoneID: phoneID, mode: "voice", context: context)
                    }

                    switch result {
                        case .success:
                            debugLog("[SideSign] 2FA code verified successfully!")
                            return
                        case .retry(let message):
                            debugLog("[SideSign] 2FA verification failed, retrying: \(message)")
                            switch channel {
                                case .trustedDevice:
                                    currentRequest = .trustedDevice(error: message)
                                case .sms(let phoneID):
                                    currentRequest = .sms(phoneNumbers: phoneNumbers, activeID: phoneID, error: message)
                                case .voice(let phoneID):
                                    currentRequest = .voice(phoneNumbers: phoneNumbers, activeID: phoneID, error: message)
                            }
                    }

                case .cancel:
                    debugLog("[SideSign] User cancelled 2FA.")
                    throw DeveloperPortalError.userCancelled
            }
        }
    }

    private func sendTrustedDevice2FACodeRequest(context: TwoFactorAuthContext) async throws {
        debugLog("[SideSign] Requesting trusted device 2FA code...")
        verboseLog("[SideSign] sendTrustedDevice2FACodeRequest for dsid: \(context.dsid)")

        var request = makeTwoFactorAuthRequest(url: Constants.URLs.trustedDevice, context: context)
        request.httpMethod = "GET"

        if let allHeaders = request.allHTTPHeaderFields {
            verboseLog("[SideSign] sendTrustedDevice2FACodeRequest HTTP headers: \(prettyJSONString(from: sanitizeHeadersForLogging(allHeaders)))")
        }

        let (data, response) = try await session.data(for: request)
        let httpResponse = response as? HTTPURLResponse
        let statusCode = httpResponse?.safeStatusCode ?? 0
        try throwIfXMLUIErrorAlert(in: data, statusCode: statusCode, actionName: "sendTrustedDevice2FACodeRequest")

        guard statusCode == HTTPStatusCodes.ok else {
            let rawStr = prettyJSONString(from: data)
            debugLog("[SideSign] sendTrustedDevice2FACodeRequest failed (HTTP \(statusCode)): \(rawStr)")
            throw ServerError.badServerResponse(reason: "Trusted device request failed (HTTP \(statusCode))", jsonPayload: rawStr)
        }
    }

    private func sendPhone2FACodeRequest(mode requestedMode: String,
                                      phoneID requestedPhoneID: String? = nil,
                                      knownPhoneNumbers: [TrustedPhoneNumber] = [],
                                      context: TwoFactorAuthContext) async throws -> TwoFactorAuthPhoneCodeResponse
    {
        debugLog("[SideSign] Requesting secondary/phone 2FA code (mode: \(requestedMode), phoneID: \(requestedPhoneID ?? "auto"))...")
        verboseLog("[SideSign] sendPhone2FACodeRequest for dsid: \(context.dsid), requestedMode: \(requestedMode), phoneID: \(requestedPhoneID ?? "nil")")

        let sanitizedPhoneID: String = {
            if let id = requestedPhoneID?.trimmingCharacters(in: .whitespacesAndNewlines), !id.isEmpty {
                return id
            }
            return "1"
        }()

        let serverInfo: [String: any Sendable] = [
            "mode": requestedMode,
            "phoneNumber.id": sanitizedPhoneID
        ]

        var request = makeTwoFactorAuthRequest(url: Constants.URLs.phonePutURL(mode: requestedMode), context: context)
        request.httpMethod = "POST"
        request.httpBody = try PropertyListSerialization.data(fromPropertyList: [
            "serverInfo": serverInfo
        ], format: .xml, options: 0)

        if let allHeaders = request.allHTTPHeaderFields {
            verboseLog("[SideSign] sendPhone2FACodeRequest HTTP headers: \(prettyJSONString(from: sanitizeHeadersForLogging(allHeaders)))")
        }

        let (data, response) = try await session.data(for: request)
        let httpResponse = response as? HTTPURLResponse
        let statusCode = httpResponse?.safeStatusCode ?? 0

        let rawStr = prettyJSONString(from: data)
        verboseLog("[SideSign] sendPhone2FACodeRequest raw response (HTTP \(statusCode)): \(rawStr)")

        try throwIfXMLUIErrorAlert(in: data, statusCode: statusCode, actionName: "sendPhone2FACodeRequest")

        let responseDict = parsePlistOrJSON(data)
        let errorCode = responseDict?["ec"] as? Int ?? 0
        let errorMsg = (responseDict?["em"] as? String)
                   ?? ((responseDict?["Status"] as? [String: any Sendable])?["em"] as? String)

        if errorCode == GrandSlamAuthErrorCodes.tooManyAttempts
            || errorCode == GrandSlamAuthErrorCodes.tooManyCodesRequested
            || errorCode == GrandSlamAuthErrorCodes.rateLimited
            || statusCode == HTTPStatusCodes.tooManyRequests
        {
            let msg = errorMsg ?? "Verification codes cannot be sent to this phone number at this time. Please try again later."
            debugLog("[SideSign] sendPhone2FACodeRequest rate-limited (\(errorCode), HTTP \(statusCode)): \(msg)")
            throw DeveloperPortalError.tooManyAttempts(cause: msg)
        } else if errorCode != 0 {
            let msg = errorMsg ?? "Failed to request verification code from Apple."
            debugLog("[SideSign] sendPhone2FACodeRequest error (\(errorCode), HTTP \(statusCode)): \(msg)")
            throw ServerError.underlyingError(code: errorCode, message: msg)
        }

        guard statusCode == HTTPStatusCodes.ok else {
            let reason = errorMsg ?? HTTPStatusCodes.localizedDescription(for: statusCode)
            debugLog("[SideSign] sendPhone2FACodeRequest failed (HTTP \(statusCode)): \(reason)")
            throw ServerError.badServerResponse(reason: reason, jsonPayload: rawStr)
        }

        var parsedNumbers = parseTrustedPhoneNumbers(from: responseDict)
        if parsedNumbers.isEmpty {
            parsedNumbers = knownPhoneNumbers
        }
        let singlePhoneDict = responseDict?["phoneNumber"] as? [String: any Sendable]
        let phoneListFirst = (responseDict?["phoneNumbers"] as? [[String: any Sendable]])?.first
        let trustedPhoneListFirst = (responseDict?["trustedPhoneNumbers"] as? [[String: any Sendable]])?.first
        let phoneDict = singlePhoneDict ?? phoneListFirst ?? trustedPhoneListFirst

        let (xmluiServerPhoneID, xmluiServerMode) = parseXMLUIServerInfo(from: data)

        let rawPhoneID = (phoneDict?["id"] as? CustomStringConvertible)?.description.trimmingCharacters(in: .whitespacesAndNewlines)
        let resolvedPhoneID: String? = (rawPhoneID?.isEmpty == false) ? rawPhoneID : xmluiServerPhoneID
        let resolvedRequestedID: String? = (requestedPhoneID?.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty == false) ? requestedPhoneID : nil

        let phoneID = resolvedPhoneID ?? resolvedRequestedID ?? parsedNumbers.first?.id ?? "1"
        let activeMode = (phoneDict?["mode"] as? String) ?? xmluiServerMode ?? requestedMode

        let numberWithDialCode = phoneDict?["numberWithDialCode"] as? String
        let obfuscatedNumber = phoneDict?["obfuscatedNumber"] as? String
        let lastTwoDigits = (phoneDict?["lastTwoDigits"] as? String).map { "••\($0)" }
        let xmluiNumber = parseXMLUIObfuscatedNumber(from: data)
        let matchedNumber = parsedNumbers.first(where: { $0.id == phoneID })?.number

        let numberObfuscated = numberWithDialCode
                            ?? obfuscatedNumber
                            ?? lastTwoDigits
                            ?? xmluiNumber
                            ?? matchedNumber
                            ?? ""
        if let idx = parsedNumbers.firstIndex(where: { $0.id == phoneID }), !numberObfuscated.isEmpty {
            parsedNumbers[idx] = TrustedPhoneNumber(id: phoneID, number: numberObfuscated)
        } else if parsedNumbers.isEmpty && !numberObfuscated.isEmpty {
            parsedNumbers = [TrustedPhoneNumber(id: phoneID, number: numberObfuscated)]
        }
        debugLog("[SideSign] sendPhone2FACodeRequest received phone response (id: \(phoneID), mode: \(activeMode), number: \(numberObfuscated), total phones: \(parsedNumbers.count))")

        return TwoFactorAuthPhoneCodeResponse(
            phoneID: phoneID,
            activeMode: activeMode,
            phoneNumbers: parsedNumbers,
            statusCode: statusCode
        )
    }

    private func validateTrustedDevice2FACode(code: String, context: TwoFactorAuthContext) async throws -> TwoFactorAuthValidationResult {
        var verifyRequest = makeTwoFactorAuthRequest(url: Constants.URLs.grandSlamValidate, context: context)
        verifyRequest.httpMethod = "POST"
        verifyRequest.httpBody = Data()
        verifyRequest.setValue(code, forHTTPHeaderField: "security-code")
        // useragent for ios
        let ua = sanitizeHTTPHeaderValue(context.anisetteData.userAgent)
        verifyRequest.setValue(!ua.isEmpty ? ua : AnisetteConstants.defaultUserAgent, forHTTPHeaderField: "User-Agent")
        verifyRequest.setValue(context.dsid, forHTTPHeaderField: "X-Apple-I-DSID")

        if let allHeaders = verifyRequest.allHTTPHeaderFields {
            verboseLog("[SideSign] validateTrustedDevice2FACode HTTP headers: \(prettyJSONString(from: sanitizeHeadersForLogging(allHeaders)))")
        }

        debugLog("[SideSign] Verifying trusted device security code...")
        let (verifyData, verifyResponse) = try await session.data(for: verifyRequest)
        let verifyHttpResponse = verifyResponse as? HTTPURLResponse
        let verifyStatusCode = verifyHttpResponse?.safeStatusCode ?? 0

        return try parseTwoFactorAuthVerifyResponse(data: verifyData, statusCode: verifyStatusCode, requirePeToken: false, httpResponse: verifyHttpResponse)
    }

    private func validatePhone2FACode(code: String,
                                      phoneID: String,
                                      mode: String,
                                      context: TwoFactorAuthContext) async throws -> TwoFactorAuthValidationResult
    {
        var verifyRequest = makeTwoFactorAuthRequest(url: Constants.URLs.phoneSecurityCode, context: context)
        verifyRequest.httpMethod = "POST"
        verifyRequest.httpBody = try PropertyListSerialization.data(fromPropertyList: [
            "securityCode.code": code,
            "serverInfo": ["mode": mode, "phoneNumber.id": phoneID]
        ], format: .xml, options: 0)

        if let allHeaders = verifyRequest.allHTTPHeaderFields {
            verboseLog("[SideSign] validatePhone2FACode HTTP headers: \(prettyJSONString(from: sanitizeHeadersForLogging(allHeaders)))")
        }

        debugLog("[SideSign] Verifying secondary security code...")
        let (verifyData, verifyResponse) = try await session.data(for: verifyRequest)
        let verifyHttpResponse = verifyResponse as? HTTPURLResponse
        let verifyStatusCode = verifyHttpResponse?.safeStatusCode ?? 0

        return try parseTwoFactorAuthVerifyResponse(data: verifyData, statusCode: verifyStatusCode, requirePeToken: true, httpResponse: verifyHttpResponse)
    }

    private func parseTwoFactorAuthVerifyResponse(data: Data,
                                                  statusCode: Int,
                                                  requirePeToken: Bool,
                                                  httpResponse: HTTPURLResponse?) throws -> TwoFactorAuthValidationResult
    {
        let verifyDictionary = parsePlistOrJSON(data)
        let (xmluiTitle, xmluiMessage) = parseXMLUIAlertMessage(from: data)
        let responseDict = (verifyDictionary?["Response"] as? [String: any Sendable]) ?? verifyDictionary
        let statusDict = (responseDict?["Status"] as? [String: any Sendable]) ?? (verifyDictionary?["Status"] as? [String: any Sendable])
        let errorCode = (statusDict?["ec"] as? Int)
                     ?? (responseDict?["ec"] as? Int)
                     ?? (verifyDictionary?["ec"] as? Int)
                     ?? 0
        let errorMsg = (statusDict?["em"] as? String)
                    ?? (responseDict?["em"] as? String)
                    ?? (verifyDictionary?["em"] as? String)
                    ?? xmluiMessage
                    ?? xmluiTitle

        if errorCode == GrandSlamAuthErrorCodes.tooManyAttempts
            || errorCode == GrandSlamAuthErrorCodes.tooManyCodesRequested
            || statusCode == HTTPStatusCodes.tooManyRequests
        {
            let msg = errorMsg ?? "Too many verification code attempts. Please try again later."
            debugLog("[SideSign] Too many 2FA attempts (\(errorCode), HTTP \(statusCode)): \(msg)")
            throw DeveloperPortalError.tooManyAttempts(cause: msg)
        } else if errorCode == GrandSlamAuthErrorCodes.incorrectVerificationCode {
            let msg = errorMsg ?? "Incorrect verification code. Please try again."
            debugLog("[SideSign] Incorrect 2FA verification code (\(errorCode), HTTP \(statusCode)): \(msg)")
            return .retry(message: msg)
        } else if errorCode != 0 {
            let msg = errorMsg ?? "2FA verification error"
            debugLog("[SideSign] 2FA verification error (\(errorCode), HTTP \(statusCode)): \(msg)")
            throw ServerError.underlyingError(code: errorCode, message: msg)
        }

        if xmluiTitle != nil || xmluiMessage != nil {
            let message = xmluiMessage ?? errorMsg ?? xmluiTitle ?? "Verification failed"
            debugLog("[SideSign] 2FA verification fatal alert from Apple (HTTP \(statusCode)): \(message)")
            throw DeveloperPortalError.invalid2FAResponse(cause: message)
        }

        guard statusCode == HTTPStatusCodes.ok || statusCode == HTTPStatusCodes.noContent else {
            let rawStr = prettyJSONString(from: data)
            let reason = errorMsg ?? HTTPStatusCodes.localizedDescription(for: statusCode)
            debugLog("[SideSign] 2FA verification failed (HTTP \(statusCode)): \(reason) - body: \(rawStr)")
            return .retry(message: reason)
        }

        if requirePeToken {
            guard httpResponse?.allHeaderFields.keys.contains(where: { ($0 as? String)?.lowercased() == "x-apple-pe-token" }) == true else {
                let rawStr = prettyJSONString(from: data)
                let reason = errorMsg ?? "Incorrect verification code or missing session token"
                debugLog("[SideSign] Secondary code verification failed (HTTP \(HTTPStatusCodes.ok) missing PE token header): \(reason) - Body: \(rawStr)")
                return .retry(message: reason)
            }
        }

        return .success
    }

    private func makeTwoFactorAuthRequest(url: URL, context: TwoFactorAuthContext) -> URLRequest {
        let identityToken = "\(context.dsid):\(context.idmsToken)"
        let encodedIdentityToken = Data(identityToken.utf8).base64EncodedString()

        var request = URLRequest(url: url)
        let a = context.anisetteData
        let h = customHeaderútomHeaders
        // client info
        let ua = sanitizeHTTPHeaderValue(a.userAgent)
        let gsUA = !ua.isEmpty ? ua : AnisetteConstants.defaultUserAgent

        let headers: [String: String] = [
            "Accept": "application/x-buddyml",
            "Accept-Language": "en-us",
            "Content-Type": "application/x-plist",
            "User-Agent": gsUA,
            "X-Apple-App-Info": h.grandSlam.authApp,
            "X-Xcode-Version": context.xcodeVersion,
            "X-Apple-Identity-Token": encodedIdentityToken,
            "X-Apple-I-DSID": context.dsid,
            "X-Apple-I-MD": a.oneTimePassword,
            "X-Apple-I-MD-M": a.machineID,
            "X-Mme-Device-Id": a.deviceID,
            "X-MMe-Client-Info": sanitizeHTTPHeaderValue(a.clientInfo),
            "X-Apple-I-MD-LU": a.localUserID,
            "X-Apple-I-MD-RINFO": a.routingInfo,
            "X-Apple-I-SRL-NO": a.serialNumber,
            "X-Apple-I-Client-Time": a.clientTime,
            "X-Apple-Locale": a.locale,
            "X-Apple-I-TimeZone": a.timeZone,
            "Connection": "close"
        ]
        headers.forEach { request.setValue($1, forHTTPHeaderField: $0) }
        return request
    }

    private func parsePlistOrJSON(_ data: Data) -> [String: any Sendable]? {
           (try? PropertyListSerialization.propertyList(from: data, format: nil)) as? [String: any Sendable]
        ?? (try? JSONSerialization.jsonObject(with: data, options: [])) as? [String: any Sendable]
    }
}
