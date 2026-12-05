{-# LANGUAGE DeriveAnyClass #-}
{-# LANGUAGE DeriveGeneric #-}
{-# LANGUAGE DerivingStrategies #-}

{- |
Module: Crypto.Curve.Secp256k1.MuSig2.Internal.Error
Copyright: (c) 2025 Jose Storopoli
License: MIT
Maintainer: Jose Storopoli <jose@storopoli.com>

Error types. None of them carries secret data.

Not part of the public API; "Crypto.Curve.Secp256k1.MuSig2" re-exports them.
-}
module Crypto.Curve.Secp256k1.MuSig2.Internal.Error (
  DecodeError (..),
  KeyAggError (..),
  NonceGenError (..),
  SignError (..),
) where

import Control.DeepSeq (NFData)
import Control.Exception (Exception)
import GHC.Generics (Generic)

-- | Why a byte string (or a @ppad-secp256k1@ point) is not a valid value of the requested type.
data DecodeError
  = -- | The input has the wrong length.
    InvalidLength
      { expectedLength :: !Int
      -- ^ Length of the encoding, in bytes.
      , actualLength :: !Int
      -- ^ Length of the input, in bytes.
      }
  | {- | Not the encoding of a point on the curve: unknown prefix byte, an
    x-coordinate that is not below the field size or not on the curve, or
    (for 'Crypto.Curve.Secp256k1.MuSig2.pubKeyFromPoint') a point that does
    not satisfy the curve equation.
    -}
    InvalidPoint
  | -- | The point at infinity where a finite point is required.
    PointAtInfinity
  | -- | A scalar that is not below the group order \(n\).
    ScalarOutOfRange
  | -- | A scalar that must be non-zero (a secret key or nonce) is zero.
    ScalarZero
  deriving stock (Eq, Show, Generic)
  deriving anyclass (NFData)

instance Exception DecodeError

-- | Key aggregation and tweaking failures.
data KeyAggError
  = -- | More than \(2^{32} - 1\) public keys.
    TooManyPublicKeys
  | -- | The aggregate public key is the point at infinity (the keys cancel out).
    AggPubKeyAtInfinity
  | -- | Applying a tweak gave the point at infinity.
    TweakResultAtInfinity
  | -- | The BIP-341 Taproot tweak hash is not below the group order (negligible probability).
    TaprootTweakOutOfRange
  | -- | The Taproot merkle root is not 32 bytes; carries the actual length.
    InvalidMerkleRootLength !Int
  deriving stock (Eq, Show, Generic)
  deriving anyclass (NFData)

instance Exception KeyAggError

{- | Nonce generation failures. 'Crypto.Curve.Secp256k1.MuSig2.nonceGen'
fails only for invalid inputs; the last two constructors come from the
functions of "Crypto.Curve.Secp256k1.MuSig2.Unsafe".
-}
data NonceGenError
  = -- | The optional secret key does not belong to the signer's public key.
    NonceSecKeyMismatch
  | -- | The extra input is longer than \(2^{32} - 1\) bytes.
    NonceExtraInputTooLong
  | {- | The message is longer than \(2^{64} - 1\) bytes (BIP-327's limit; a
    'Data.ByteString.ByteString' cannot be that long on 64-bit platforms).
    -}
    NonceMessageTooLong
  | -- | The random bytes are not 32 bytes long; carries the actual length.
    InvalidRandLength !Int
  | {- | A derived nonce scalar is zero, so no nonce exists for these inputs.
    Happens with negligible probability (a hash would have to be \(0\) or
    \(n\)); 'Crypto.Curve.Secp256k1.MuSig2.nonceGen' draws again instead.
    -}
    NonceIsZero
  deriving stock (Eq, Show, Generic)
  deriving anyclass (NFData)

instance Exception NonceGenError

{- | Signing failures.

'Crypto.Curve.Secp256k1.MuSig2.sign' consumes the secret nonce before any
check, so after any of these errors the nonce is used up: generate a new one
and start again from the first round.
-}
data SignError
  = -- | The secret nonce was already used, by an earlier 'Crypto.Curve.Secp256k1.MuSig2.sign' or an export.
    SecNonceAlreadyUsed
  | -- | The secret nonce was generated for a different public key than the secret key's.
    SecNonceKeyMismatch
  | {- | The secret nonce was generated with an aggregate public key or a
    message (in 'Crypto.Curve.Secp256k1.MuSig2.NonceInputs') that differs
    from the session's 'Crypto.Curve.Secp256k1.MuSig2.aggXOnlyPubKey' or
    message.
    -}
    SecNonceSessionMismatch
  | -- | The secret key's public key is not one of the session's public keys.
    SignerNotInSession
  | {- | The partial signature did not pass verification before being returned
    (a bug or a fault, e.g. a bit flip).
    -}
    SelfVerificationFailed
  | -- | 'Crypto.Curve.Secp256k1.MuSig2.deterministicSign': the auxiliary randomness is not 32 bytes long; carries the actual length.
    InvalidAuxRandLength !Int
  | {- | 'Crypto.Curve.Secp256k1.MuSig2.deterministicSign': a derived nonce
    scalar is zero. Happens with negligible probability (a hash would have to
    be \(0\) or \(n\)).
    -}
    DeterministicNonceIsZero
  | {- | 'Crypto.Curve.Secp256k1.MuSig2.deterministicSign': a half of the other
    signers' aggregate nonce is the point at infinity. BIP-327 parses it as a
    public nonce, so it rejects this and blames the nonce aggregator.
    -}
    AggOtherNonceAtInfinity
  deriving stock (Eq, Show, Generic)
  deriving anyclass (NFData)

instance Exception SignError
