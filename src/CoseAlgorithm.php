<?php

namespace lbuchs\WebAuthn;

/**
 * COSE algorithm identifiers supported for credential public keys
 * https://www.iana.org/assignments/cose/cose.xhtml#algorithms
 * @license https://github.com/lbuchs/WebAuthn/blob/master/LICENSE MIT
 */
class CoseAlgorithm {
    const EDDSA = -8;   // EdDSA, Ed25519 curve only
    const ES256 = -7;   // ECDSA P-256 with SHA-256
    const ES384 = -35;  // ECDSA P-384 with SHA-384
    const ES512 = -36;  // ECDSA P-521 with SHA-512
    const RS256 = -257; // RSASSA-PKCS1-v1_5 with SHA-256

    /**
     * algorithms used when none are configured, in order of preference
     */
    const DEFAULT = [self::EDDSA, self::ES256, self::RS256];

    /**
     * all algorithms this library can verify
     */
    const SUPPORTED = [self::EDDSA, self::ES512, self::ES384, self::ES256, self::RS256];

    /**
     * checks if the algorithm is supported by this library and the installed crypto extensions
     * @param int $alg COSE algorithm identifier
     * @return bool
     */
    public static function isAvailable($alg) {
        switch ($alg) {
            case self::EDDSA: return \function_exists('sodium_crypto_sign_verify_detached') || \in_array('ed25519', \openssl_get_curve_names(), true);
            case self::ES256: return \in_array('prime256v1', \openssl_get_curve_names(), true);
            case self::ES384: return \in_array('secp384r1', \openssl_get_curve_names(), true);
            case self::ES512: return \in_array('secp521r1', \openssl_get_curve_names(), true);
            case self::RS256: return true;
        }
        return false;
    }
}
