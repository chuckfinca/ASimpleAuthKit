import Foundation
import FirebaseAuth

@MainActor
internal protocol FirebaseAuthClientProtocol {
    var currentUser: FirebaseAuth.User? { get }

    func addStateDidChangeListener(_ listener: @escaping (FirebaseAuth.Auth, FirebaseAuth.User?) -> Void) -> AuthStateDidChangeListenerHandle
    func removeStateDidChangeListener(_ handle: AuthStateDidChangeListenerHandle)

    func signOut() throws

    func signIn(withEmail email: String, password: String) async throws -> AuthDataResult
    func createUser(withEmail email: String, password: String) async throws -> AuthDataResult
    func sendPasswordReset(withEmail email: String) async throws
    func signIn(with credential: AuthCredential) async throws -> AuthDataResult

    func link(user: FirebaseAuth.User, with credential: AuthCredential) async throws -> AuthDataResult
    func sendEmailVerification(for user: FirebaseAuth.User) async throws

    func getIDToken(for user: FirebaseAuth.User, forcingRefresh: Bool) async throws -> String
}
