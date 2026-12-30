import CGoldilocks
import Foundation
import Testing
@testable import Goldilocks

@Suite("Ed448 strictness")
struct Ed448StrictnessTests {
    let seed = [UInt8](repeating: 0x11, count: 57)
    let message = Array("msg".utf8)

    /// The group order, little-endian, in 57 bytes.
    static let order: [UInt8] = .init(hex: """
        f34458ab92c27823558fc58d72c26c219036d6ae49db4ec4e923ca7cffffffff
        ffffffffffffffffffffffffffffffffffffffffffffff3f00
        """)

    static func addingOrder(to signature: [UInt8], times: Int) -> [UInt8] {
        var out = signature
        for _ in 0..<times {
            var carry = 0
            for i in 0..<57 {
                carry += Int(out[57 + i]) + Int(order[i])
                out[57 + i] = UInt8(carry & 255)
                carry >>= 8
            }
        }
        return out
    }

    @Test("A signature whose S is not below the group order is refused", arguments: [1, 2, 3, 1023])
    func largeS(times: Int) throws {
        let publicKey = try Goldilocks.Ed448.derivePublicKey(privateKey: seed)
        let signature = try Goldilocks.Ed448.sign(message: message, privateKey: seed)
        #expect(try Goldilocks.Ed448.verify(signature: signature, message: message, publicKey: publicKey))
        let other = Self.addingOrder(to: signature, times: times)
        #expect(try !Goldilocks.Ed448.verify(signature: other, message: message, publicKey: publicKey))
    }

    @Test("S equal to the group order, and a set last byte, are refused")
    func boundaryS() throws {
        let publicKey = try Goldilocks.Ed448.derivePublicKey(privateKey: seed)
        let signature = try Goldilocks.Ed448.sign(message: message, privateKey: seed)
        var lastByte = signature
        lastByte[113] = 1
        for bad in [Array(signature[..<57]) + Self.order, lastByte] {
            #expect(try !Goldilocks.Ed448.verify(signature: bad, message: message, publicKey: publicKey))
        }
    }

    @Test("Signing refuses a public key that belongs to another private key")
    func mismatchedPublicKey() throws {
        let publicKey = try Goldilocks.Ed448.derivePublicKey(privateKey: seed)
        let expected = try Goldilocks.Ed448.sign(message: message, privateKey: seed)
        #expect(try Goldilocks.Ed448.sign(message: message, privateKey: seed, publicKey: publicKey) == expected)
        var other = publicKey
        other[0] ^= 1
        #expect(throws: Goldilocks.Error.publicKeyMismatch) {
            try Goldilocks.Ed448.sign(message: message, privateKey: seed, publicKey: other)
        }
    }

    @Test("The C SHAKE functions return 0 on success")
    func shakeResults() {
        var sponge = cg_shake_sponge_s()
        cg_shake_init(&sponge, CG_SHAKE_128)
        #expect(cg_shake_update(&sponge, [1, 2, 3], 3) == 0)
        var out = [UInt8](repeating: 0, count: 4)
        #expect(cg_shake_output(&sponge, &out, 4) == 0)
        #expect(cg_shake_hash(CG_SHAKE_256, [1], 1, &out, 4) == 0)
    }
}
