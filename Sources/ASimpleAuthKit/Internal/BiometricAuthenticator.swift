import Foundation
import LocalAuthentication

internal class BiometricAuthenticator: BiometricAuthenticatorProtocol {

    var isBiometricsAvailable: Bool {
        LAContext().canEvaluatePolicy(.deviceOwnerAuthenticationWithBiometrics, error: nil)
    }

    var biometryTypeString: String {
        let context = LAContext()
        // biometryType is .none until a policy has been evaluated.
        _ = context.canEvaluatePolicy(.deviceOwnerAuthenticationWithBiometrics, error: nil)

        switch context.biometryType {
        case .faceID: return "Face ID"
        case .touchID: return "Touch ID"
        default: return "Biometrics"
        }
    }

    func authenticate(reason: String, completion: @escaping (Result<Void, AuthError>) -> Void) {
        let context = LAContext()
        guard context.canEvaluatePolicy(.deviceOwnerAuthenticationWithBiometrics, error: nil) else {
            completion(.failure(.biometricsNotAvailable))
            return
        }

        context.evaluatePolicy(.deviceOwnerAuthenticationWithBiometrics, localizedReason: reason) { success, error in
            DispatchQueue.main.async {
                completion(success ? .success(()) : .failure(AuthError.makeBiometricsFailedError(error)))
            }
        }
    }
}
