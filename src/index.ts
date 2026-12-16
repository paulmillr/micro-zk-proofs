/*! micro-zk-proofs - MIT License (c) 2025 Paul Miller (paulmillr.com) */
import type { BlsCurvePair as BLSCurvePair } from '@noble/curves/abstract/bls.js';
import { interleavedMSMUnsafe, mulAddUnsafe, pippenger } from '@noble/curves/abstract/curve.js';
import {
  FFT,
  FFTCore,
  poly as polyCurves,
  reverseBits,
  rootsOfUnity,
} from '@noble/curves/abstract/fft.js';
import type { Fp12, Fp2 } from '@noble/curves/abstract/tower.js';
import type { WeierstrassPoint, WeierstrassPointCons } from '@noble/curves/abstract/weierstrass.js';
import { bn254 as nobleBn254 } from '@noble/curves/bn254.js';
import { bytesToNumberBE } from '@noble/curves/utils.js';
import { randomBytes } from '@noble/hashes/utils.js';
import { resolveArtifactLimits, type ArtifactLimits } from './artifact-limits.js';
import type { MSMInput } from './msm-worker.ts';
import { modifyArgs, msmFast } from './msm.ts';

export type { TArg, TRet } from '@noble/hashes/utils.js';
export type { ArtifactLimits } from './artifact-limits.js';

// It is hard to make groth16 async / fast, because MSM perf is
// non-linear (2048 => 1024 points is not 2x faster).
// It also depends on hamming weight (amount of zeros) on scalars.
// Workers may not significantly increase performance on small circuits.
// Check out 'msm.ts' for web workers.

// Utils
/** Bidirectional value coder. */
export interface Coder<F, T> {
  /**
   * Encodes a value into its serialized form.
   * @param from - Value to encode.
   * @returns Encoded representation.
   */
  encode(from: F): T;
  /**
   * Decodes a serialized value back into its native form.
   * @param to - Encoded representation to decode.
   * @returns Decoded value.
   */
  decode(to: T): F;
}
type RandFn = (len: number) => Uint8Array;
const U32_MAX = 0xffffffff;
const MAX_DOMAIN_BITS = 30;
const MAX_TOXIC_T_ATTEMPTS = 128;
const MAX_BIGINT_CONVERSION_DEPTH = 256;
const MIN_BIGINT_CYCLE_CHECK_DEPTH = 32;
const _0n = /* @__PURE__ */ BigInt(0);
const _1n = /* @__PURE__ */ BigInt(1);

function log2(n: number) {
  // Domain sizes are serialized as U32LE in witness artifacts, and clz32 truncates above uint32.
  if (!Number.isSafeInteger(n) || n <= 0 || n > U32_MAX)
    throw new Error(`expected uint32 positive integer, got ${n}`);
  return 31 - Math.clz32(n);
}

// Basic utility to deep convert bigints to strings and back with bounded call-stack use.
function deepConvert(root: any, mapper: (value: any) => any): any {
  const active: object[] = [];
  const visit = (value: any, depth: number): any => {
    if (depth > MAX_BIGINT_CONVERSION_DEPTH)
      throw new Error(`maximum bigint conversion depth exceeded (${MAX_BIGINT_CONVERSION_DEPTH})`);
    const mapped = mapper(value);
    if (mapped !== undefined) return mapped;
    if (value === null || typeof value !== 'object') return value;
    // Ordinary proof/key JSON is shallow. Delay the ancestor scan until a cycle could otherwise
    // consume meaningful work; the hard depth limit remains an unconditional backstop.
    if (depth >= MIN_BIGINT_CYCLE_CHECK_DEPTH && active.includes(value))
      throw new Error('cyclic bigint conversion value');
    active.push(value);
    const converted = Array.isArray(value)
      ? value.map((item) => visit(item, depth + 1))
      : Object.fromEntries(
          Object.entries(value).map(([key, item]) => [key, visit(item, depth + 1)])
        );
    active.pop();
    return converted;
  };
  return visit(root, 0);
}
// TODO: should be something like 'Deep' type here?
// prettier-ignore
/** Recursively converts bigint leaves into decimal strings. */
export type BigintToString<T> =
  T extends bigint ? `${T}` :
  T extends Array<infer U> ? Array<BigintToString<U>> :
  T extends null ? null :
  T extends object ? { [K in keyof T]: BigintToString<T[K]> } :
  T;

// prettier-ignore
/** Recursively converts decimal-string leaves back into bigint values. */
export type StringToBigint<T> =
  T extends `-${string}` ? T :
  T extends `${bigint}` ? bigint :
  T extends Array<infer U> ? Array<StringToBigint<U>> :
  T extends null ? null :
  T extends object ? { [K in keyof T]: StringToBigint<T[K]> } :
  T;
/**
 * Helper to serialize bigint-heavy objects through JSON-compatible strings.
 * Structures deeper than 256 levels and cyclic values reject explicitly.
 * @example
 * Encode bigint-heavy data for JSON transport, then decode it back.
 * ```ts
 * const encoded = stringBigints.encode({ value: 1n });
 * const decoded = stringBigints.decode(encoded);
 * ```
 */
export const stringBigints: {
  encode: <F>(o: F) => BigintToString<F>;
  decode: <T>(o: T) => StringToBigint<T>;
} = /* @__PURE__ */ Object.freeze({
  encode: <F>(o: F): BigintToString<F> => {
    return deepConvert(o, (o) => {
      if (typeof o !== 'bigint') return undefined;
      // Old proof/key JSON is unsigned field-element data; signed values would not decode back.
      if (o < _0n) throw new Error(`expected non-negative bigint, got ${o}`);
      return o.toString(10);
    }) as BigintToString<F>;
  },
  decode: <T>(o: T): StringToBigint<T> => {
    // Only canonical unsigned base-10 strings are decoded for proof/key JSON compatibility.
    return deepConvert(o, (o) =>
      typeof o == 'string' && /^(0|[1-9][0-9]*)$/.test(o) ? BigInt(o) : undefined
    ) as StringToBigint<T>;
  },
});

const allPreparedProvingKeys = new WeakSet<object>();
const allPreparedVerificationKeys = new WeakSet<object>();

function pointCoder<T, F>(
  cons: WeierstrassPointCons<T>,
  coder: Coder<T, F>
): Coder<WeierstrassPoint<T>, [F, F, F]> {
  return Object.freeze({
    encode: (p: WeierstrassPoint<T>): [F, F, F] => {
      const { X: px, Y: py, Z: pz } = cons.fromAffine(p.toAffine());
      return [coder.encode(px), coder.encode(py), coder.encode(pz)];
    },
    decode: (p: [F, F, F] | undefined) => {
      // snarkjs-style proving keys use null placeholders for zero C-query entries.
      if (!p) return cons.ZERO; // sometimes can be null?
      // TODO: validation increases time 3x
      // res.assertValidity();
      return new cons(coder.decode(p[0]), coder.decode(p[1]), coder.decode(p[2]));
    },
  });
}

/** One linear constraint side keyed by signal index. */
export type Constraint = Record<number, bigint>;
/** Jacobian point over G1. */
export type G1Point = [bigint, bigint, bigint];
/** Jacobian point over G2. */
export type G2Point = [[bigint, bigint], [bigint, bigint], [bigint, bigint]];
/** Sparse coefficient reference inside a proving key matrix. */
export type Coefficient = {
  /** Field coefficient value. */
  value: bigint;
  /** Matrix index that owns the coefficient. */
  matrix: number;
  /** Constraint row index. */
  constraint: number;
  /** Signal column index. */
  signal: number;
};

/**
 * Groth16 proving key.
 * @warning Query points are decoded without curve or subgroup validation. Authenticate proving
 * keys before using them with private witnesses.
 */
export interface ProvingKey {
  /** Protocol name. */
  protocol?: 'groth';
  /** Total number of circuit variables. */
  nVars: number;
  /**
   * Number of public signals, including outputs and inputs.
   * Validate this value against trusted circuit metadata before proving.
   */
  nPublic: number;
  /** Log2 of the evaluation domain size. */
  domainBits: number;
  /** Evaluation domain size. */
  domainSize: number;
  // Polynominals
  /** Sparse A-matrix polynomials. */
  polsA?: Constraint[];
  /** Sparse B-matrix polynomials. */
  polsB?: Constraint[];
  /** Sparse C-matrix polynomials. */
  polsC?: Constraint[];
  /** Compact coefficient table used to reconstruct the sparse matrices. */
  ccoefs?: Coefficient[];
  //
  /** A-query points in G1. */
  A: G1Point[];
  /** B-query points in G1. */
  B1: G1Point[];
  /** B-query points in G2. */
  B2: G2Point[];
  /** C-query points in G1. */
  C: G1Point[];
  //
  /** Alpha verifier key element in G1. */
  vk_alfa_1: G1Point;
  /** Beta verifier key element in G1. */
  vk_beta_1: G1Point;
  /** Delta verifier key element in G1. */
  vk_delta_1: G1Point;
  /** Beta verifier key element in G2. */
  vk_beta_2: G2Point;
  /** Delta verifier key element in G2. */
  vk_delta_2: G2Point;
  //
  /** H-exponent points used for quotient commitments. */
  hExps: G1Point[];
}

/** Groth16 verification key. */
export interface VerificationKey {
  /** Protocol name. */
  protocol?: 'groth';
  /** Number of public signals expected by the verifier. */
  nPublic: number;
  /** Public input commitment bases. */
  IC: G1Point[];
  //
  /** Alpha verifier key element in G1. */
  vk_alfa_1: G1Point;
  /** Beta verifier key element in G2. */
  vk_beta_2: G2Point;
  /** Gamma verifier key element in G2. */
  vk_gamma_2: G2Point;
  /** Delta verifier key element in G2. */
  vk_delta_2: G2Point;
}

/** Witness vector produced by a circuit execution. */
export type Witness = bigint[];

/** Groth16 proof object. */
export interface GrothProof {
  /** Protocol name. */
  protocol: 'groth';
  /** A proof element in G1. */
  pi_a: G1Point;
  /** B proof element in G2. */
  pi_b: G2Point;
  /** C proof element in G1. */
  pi_c: G1Point;
}
/** Proof together with public signals. */
export interface ProofWithSignals {
  /** Groth16 proof object. */
  proof: GrothProof;
  /** Public signals used during verification. */
  publicSignals: Witness;
  /**
   * Optional commitment points for proof systems that emit them.
   * @warning These points are not bound to this proof or its public signals. Do not accept them
   * from untrusted proofs without a complete external committed-Groth16 protocol.
   */
  commitments?: G1Point[];
}

/** Minimal circuit metadata required for setup. */
export type CircuitInfo = {
  /** Total number of circuit variables. */
  nVars: number;
  /** Number of public inputs. */
  nPubInputs: number;
  /** Number of public outputs. */
  nOutputs: number;
  /** Constraint rows in `[A, B, C]` order. */
  constraints: [Constraint, Constraint, Constraint][];
};

/** Toxic waste values produced during setup. */
export interface ToxicWaste {
  /** Secret evaluation point. */
  t: bigint;
  /** Alpha secret multiplier. */
  kalfa: bigint;
  /** Beta secret multiplier. */
  kbeta: bigint;
  /** Gamma secret multiplier. */
  kgamma: bigint;
  /** Delta secret multiplier. */
  kdelta: bigint;
}

/** Groth16 constructor options. */
export type GrothOpts = {
  /** Override the non-quadratic residue used by the FFT helper tables. */
  nqr?: number | bigint;
  /** Return toxic waste values for tests and fixture generation. */
  unsafePreserveToxic?: boolean;
  /** Resource limits checked before circuit or proving-key metadata drives allocations. */
  limits?: ArtifactLimits;
  /**
   * Reduce data-dependent leakage when using custom MSM backends by preserving zero-scalar entries.
   * Defaults to `false` to retain sparse-MSM performance.
   */
  hardenSideChannel?: boolean;
  /**
   * Custom G1 MSM implementation.
   * @param input - Point-scalar pairs to multiply.
   * @returns MSM result in G1.
   */
  G1msm?: (input: MSMInput<bigint>[]) => Promise<WeierstrassPoint<bigint>>;
  /**
   * Custom G2 MSM implementation.
   * @param input - Point-scalar pairs to multiply.
   * @returns MSM result in G2.
   */
  G2msm?: (input: MSMInput<Fp2>[]) => Promise<WeierstrassPoint<Fp2>>;
};

/** Curve points bundled together with their coders. */
export interface PointsWithCoders {
  /** G1 point constructor. */
  G1: WeierstrassPointCons<bigint>;
  /** G2 point constructor. */
  G2: WeierstrassPointCons<Fp2>;
  /** Coder for G1 points. */
  G1c: Coder<WeierstrassPoint<bigint>, G1Point>;
  /** Coder for G2 points. */
  G2c: Coder<WeierstrassPoint<Fp2>, G2Point>;
}

/** Pre-validated and pre-decoded Groth16 proving key for faster repeated proof generation. */
export interface PreparedProvingKey {
  /** Protocol name. */
  readonly protocol: 'groth';
  /** Total number of circuit variables. */
  readonly nVars: number;
  /** Number of public signals, including outputs and inputs. */
  readonly nPublic: number;
  /** Log2 of the evaluation domain size. */
  readonly domainBits: number;
  /** Evaluation domain size. */
  readonly domainSize: number;
}

/** Pre-validated and precomputed Groth16 verification key for faster repeated verification. */
export interface PreparedVerificationKey {
  /** Protocol name. */
  readonly protocol: 'groth';
  /** Number of public signals expected by the verifier. */
  readonly nPublic: number;
}

/** Snark helpers returned by `buildSnark()`. */
export interface SnarkConstructorOutput {
  /** Curve constructors and point coders used by the proof helpers. */
  utils: PointsWithCoders;
  /** Groth16 setup, proving, and verification helpers. */
  groth: {
    /**
     * Builds proving and verification keys for a circuit.
     * @param circuit - Circuit metadata and constraints.
     * @param rnd - Optional randomness source used to sample toxic waste.
     * @returns Proving key, verification key, and optional toxic waste.
     * @throws If a valid evaluation point cannot be sampled within 128 attempts.
     */
    setup(
      circuit: CircuitInfo,
      rnd?: RandFn
    ): {
      pkey: ProvingKey;
      vkey: VerificationKey;
      toxic: ToxicWaste | undefined;
    };
    /**
     * Pre-validates and decodes a proving key once for faster repeated `createProof()` calls.
     * @param pkey - Proving key.
     * @returns Opaque prepared proving key bound to this snark instance.
     */
    prepareProvingKey(pkey: ProvingKey): PreparedProvingKey;
    /**
     * Pre-validates and precomputes pairing tables for a verification key once for faster repeated `verifyProof()` calls.
     * @param vkey - Verification key.
     * @returns Opaque prepared verification key bound to this snark instance.
     */
    prepareVerificationKey(vkey: VerificationKey): PreparedVerificationKey;
    /**
     * Creates a Groth16 proof for a witness.
     * @param pkey - Proving key or prepared proving key.
     * @param witness - Witness vector.
     * @param rnd - Optional randomness source.
     * @returns Proof and public signals.
     * @warning The proving key controls which witness entries are returned as public signals.
     */
    createProof(
      pkey: ProvingKey | PreparedProvingKey,
      witness: Witness,
      rnd?: RandFn
    ): Promise<ProofWithSignals>;
    /**
     * Verifies a Groth16 proof.
     * @param vkey - Verification key or prepared verification key.
     * @param proofWithSignals - Proof plus public signals.
     * @returns `true` when the proof verifies; malformed or non-canonical inputs return `false`.
     */
    verifyProof(
      vkey: VerificationKey | PreparedVerificationKey,
      proofWithSignals: ProofWithSignals
    ): boolean;
  };
}

/**
 * Builds Groth16 helpers for a pairing-friendly curve.
 * @param curve - Pairing-friendly curve implementation.
 * @param opts - Options for FFT setup and optional MSM backends. See {@link GrothOpts}.
 * @returns Snark setup, proof, and verification helpers.
 * @throws If the curve root table exceeds the supported FFT domain size. {@link Error}
 * @example
 * Build curve-specific Groth16 helpers, then run a tiny self-contained proof round-trip.
 * ```ts
 * import { buildSnark, type CircuitInfo } from 'micro-zk-proofs';
 * const { bn254: nobleBn254 } = await import('@noble/curves/bn254.js');
 * const snark = buildSnark(nobleBn254);
 * const circuit: CircuitInfo = {
 *   nVars: 2,
 *   nPubInputs: 0,
 *   nOutputs: 0,
 *   constraints: [[{}, {}, {}]],
 * };
 * const setup = snark.groth.setup(circuit);
 * const proof = await snark.groth.createProof(setup.pkey, [1n, 0n]);
 * snark.groth.verifyProof(setup.vkey, proof);
 * ```
 */
export function buildSnark(curve: BLSCurvePair, opts: GrothOpts = {}): SnarkConstructorOutput {
  const limits = resolveArtifactLimits(opts.limits);
  // Utils
  const G1 = curve.G1.Point;
  const G2 = curve.G2.Point;
  type G1Point = typeof G1.BASE;
  type G2Point = typeof G2.BASE;

  const { Fr, Fp, Fp2, Fp12 } = curve.fields;
  const FpOrder = Fp.ORDER;
  const FrOrder = Fr.ORDER;
  const isCanonicalFp = (value: unknown): value is bigint =>
    typeof value === 'bigint' && value >= _0n && value < FpOrder;
  const isCanonicalFr = (value: unknown): value is bigint =>
    typeof value === 'bigint' && value >= _0n && value < FrOrder;
  const Fpc: Coder<bigint, bigint> = {
    encode: (from) => from,
    decode: (to) => (typeof to === 'bigint' && to >= _0n && to < FpOrder ? to : Fp.create(to)),
  };
  const Fp2c: Coder<Fp2, [bigint, bigint]> = {
    encode: (from) => [from.c0, from.c1],
    decode: (to) =>
      Fp2.create({
        c0: typeof to[0] === 'bigint' && to[0] >= _0n && to[0] < FpOrder ? to[0] : Fp.create(to[0]),
        c1: typeof to[1] === 'bigint' && to[1] >= _0n && to[1] < FpOrder ? to[1] : Fp.create(to[1]),
      }),
  };
  const G1c = pointCoder(G1, Fpc);
  const G2c = pointCoder(G2, Fp2c);
  const decodeCanonicalG1 = (raw: unknown): G1Point => {
    if (
      !Array.isArray(raw) ||
      raw.length !== 3 ||
      !isCanonicalFp(raw[0]) ||
      !isCanonicalFp(raw[1]) ||
      !isCanonicalFp(raw[2])
    )
      throw new Error('invalid canonical G1 tuple');
    const [x, y, z] = raw;
    if (z === _0n) {
      if (x === _0n && y === _1n) return G1.ZERO;
      throw new Error('non-canonical G1 point');
    }
    if (z !== _1n || y === _0n) throw new Error('non-canonical G1 point');
    return new G1(x, y, z);
  };
  const decodeCanonicalG2 = (raw: unknown): G2Point => {
    if (
      !Array.isArray(raw) ||
      raw.length !== 3 ||
      !Array.isArray(raw[0]) ||
      raw[0].length !== 2 ||
      !isCanonicalFp(raw[0][0]) ||
      !isCanonicalFp(raw[0][1]) ||
      !Array.isArray(raw[1]) ||
      raw[1].length !== 2 ||
      !isCanonicalFp(raw[1][0]) ||
      !isCanonicalFp(raw[1][1]) ||
      !Array.isArray(raw[2]) ||
      raw[2].length !== 2 ||
      !isCanonicalFp(raw[2][0]) ||
      !isCanonicalFp(raw[2][1])
    )
      throw new Error('invalid canonical G2 tuple');
    const [[x0, x1], [y0, y1], [z0, z1]] = raw as [
      [bigint, bigint],
      [bigint, bigint],
      [bigint, bigint],
    ];
    if (z0 === _0n && z1 === _0n) {
      if (x0 === _0n && x1 === _0n && y0 === _1n && y1 === _0n) return G2.ZERO;
      throw new Error('non-canonical G2 point');
    }
    if (z0 !== _1n || z1 !== _0n || (y0 === _0n && y1 === _0n))
      throw new Error('non-canonical G2 point');
    return new G2(Fp2.create({ c0: x0, c1: x1 }), Fp2.create({ c0: y0, c1: y1 }), Fp2.ONE);
  };

  const hardenSideChannel = opts.hardenSideChannel === true;
  const hasCustomG1msm = !!opts.G1msm;
  const hasCustomG2msm = !!opts.G2msm;
  const G1msm = !opts.G1msm
    ? (p: G1Point[], s: bigint[]) => (hardenSideChannel ? pippenger(G1, p, s) : msmFast(G1, p, s))
    : modifyArgs(Fr, G1, opts.G1msm, { hardenSideChannel });
  const G2msm = !opts.G2msm
    ? (p: G2Point[], s: bigint[]) => (hardenSideChannel ? pippenger(G2, p, s) : msmFast(G2, p, s))
    : modifyArgs(Fr, G2, opts.G2msm, { hardenSideChannel });

  const Frandom = (rnd: RandFn = randomBytes) => {
    // Reduce random bytes once so unsafePreserveToxic exposes the same field elements setup uses.
    return Fr.create(bytesToNumberBE(rnd(Fr.BYTES)));
  };
  const roots = rootsOfUnity(Fr, opts.nqr ? BigInt(opts.nqr) : undefined);
  // Some internal FFT paths still use signed JS shifts; reject roots that could reach bit 31+.
  if (roots.info.powerOfTwo > MAX_DOMAIN_BITS)
    throw new Error(
      `expected roots powerOfTwo <= ${MAX_DOMAIN_BITS}, got ${roots.info.powerOfTwo}`
    );
  const fftFr = FFT(roots, Fr);
  const polyFr = polyCurves(Fr, roots, undefined, fftFr);
  const checkDomainBits = (bits: number) => {
    if (!Number.isSafeInteger(bits) || bits < 0 || bits > roots.info.powerOfTwo)
      throw new Error(`expected domainBits <= ${roots.info.powerOfTwo}, got ${bits}`);
  };
  const checkCount = (value: number, name: string, allowZero = false) => {
    if (!Number.isSafeInteger(value) || value < (allowZero ? 0 : 1) || value > U32_MAX)
      throw new Error(
        `expected uint32 ${allowZero ? 'non-negative' : 'positive'} integer for ${name}, got ${value}`
      );
  };
  const checkLimit = (value: number, limit: number, name: string) => {
    if (value > limit) throw new Error(`${name} exceeds configured limit ${limit}: ${value}`);
  };
  const checkedDomainBits = (domainSize: number) => {
    checkCount(domainSize, 'domainSize');
    const bits = log2(domainSize);
    if (2 ** bits !== domainSize)
      throw new Error(`expected domainSize to be a power of two, got ${domainSize}`);
    checkDomainBits(bits);
    checkLimit(domainSize, limits.maxDomainSize, 'domainSize');
    return bits;
  };
  const checkConstraintIndex = (key: string, upperBound: number, label: string): number => {
    const len = key.length;
    if (len === 0 || (len > 1 && key.charCodeAt(0) === 48))
      throw new Error(`${label} index out of range: ${key}`);
    let n = 0;
    for (let i = 0; i < len; i++) {
      const code = key.charCodeAt(i) - 48;
      if (code < 0 || code > 9) throw new Error(`${label} index out of range: ${key}`);
      n = n * 10 + code;
      if (n >= upperBound) throw new Error(`${label} index out of range: ${key}`);
    }
    return n;
  };
  const validateCircuit = (circuit: CircuitInfo) => {
    if (circuit === null || typeof circuit !== 'object' || Array.isArray(circuit))
      throw new TypeError('"circuit" expected object, got type=' + typeof circuit);
    checkCount(circuit.nVars, 'nVars');
    checkCount(circuit.nPubInputs, 'nPubInputs', true);
    checkCount(circuit.nOutputs, 'nOutputs', true);
    checkLimit(circuit.nVars, limits.maxVariables, 'nVars');
    const nPublic = circuit.nPubInputs + circuit.nOutputs;
    if (!Number.isSafeInteger(nPublic) || nPublic >= circuit.nVars)
      throw new Error(`expected nPubInputs + nOutputs < nVars, got ${nPublic}`);
    if (!Array.isArray(circuit.constraints))
      throw new TypeError('"circuit.constraints" expected array');
    checkLimit(circuit.constraints.length, limits.maxConstraints, 'constraint count');
    const domainBits = log2(circuit.constraints.length + nPublic) + 1;
    checkDomainBits(domainBits);
    const domainSize = 2 ** domainBits;
    checkLimit(domainSize, limits.maxDomainSize, 'domainSize');
    for (let row = 0; row < circuit.constraints.length; row++) {
      const constraint = circuit.constraints[row];
      if (!Array.isArray(constraint) || constraint.length !== 3)
        throw new Error(`constraint ${row} must contain exactly three sides`);
      for (const side of constraint) {
        if (side === null || typeof side !== 'object' || Array.isArray(side))
          throw new Error(`constraint ${row} side must be an object`);
        for (const key of Object.keys(side))
          checkConstraintIndex(key, circuit.nVars, `constraint ${row}`);
      }
    }
    return { domainBits, domainSize, nPublic };
  };
  const checkArrayLength = (value: unknown, expected: number, name: string) => {
    if (!Array.isArray(value) || value.length !== expected)
      throw new Error(
        `expected ${name}.length === ${expected}, got ${Array.isArray(value) ? value.length : 'non-array'}`
      );
  };
  const validateProvingKey = (pkey: ProvingKey) => {
    if (pkey === null || typeof pkey !== 'object' || Array.isArray(pkey))
      throw new TypeError('"pkey" expected object, got type=' + typeof pkey);
    checkCount(pkey.nVars, 'pkey.nVars');
    checkCount(pkey.nPublic, 'pkey.nPublic', true);
    checkLimit(pkey.nVars, limits.maxVariables, 'pkey.nVars');
    if (pkey.nPublic >= pkey.nVars)
      throw new Error(`expected pkey.nPublic < pkey.nVars, got ${pkey.nPublic}`);
    const domainBits = checkedDomainBits(pkey.domainSize);
    if (pkey.domainBits !== domainBits)
      throw new Error(`expected pkey.domainBits === ${domainBits}, got ${pkey.domainBits}`);
    checkArrayLength(pkey.A, pkey.nVars, 'pkey.A');
    checkArrayLength(pkey.B1, pkey.nVars, 'pkey.B1');
    checkArrayLength(pkey.B2, pkey.nVars, 'pkey.B2');
    checkArrayLength(pkey.C, pkey.nVars, 'pkey.C');

    const compact = pkey.ccoefs !== undefined;
    const legacy = pkey.polsA !== undefined || pkey.polsB !== undefined || pkey.polsC !== undefined;
    if (compact === legacy)
      throw new Error('wrong proving key: expected exactly one polynomial representation');
    if (compact) {
      if (!Array.isArray(pkey.ccoefs)) throw new Error('expected pkey.ccoefs array');
      checkArrayLength(pkey.hExps, pkey.domainSize, 'pkey.hExps');
      for (const coefficient of pkey.ccoefs) {
        if (
          coefficient === null ||
          typeof coefficient !== 'object' ||
          !Number.isInteger(coefficient.matrix) ||
          coefficient.matrix < 0 ||
          coefficient.matrix > 2 ||
          !Number.isInteger(coefficient.constraint) ||
          coefficient.constraint < 0 ||
          coefficient.constraint >= pkey.domainSize ||
          !Number.isInteger(coefficient.signal) ||
          coefficient.signal < 0 ||
          coefficient.signal >= pkey.nVars
        )
          throw new Error('invalid proving-key coefficient index');
      }
    } else {
      checkArrayLength(pkey.polsA, pkey.nVars, 'pkey.polsA');
      checkArrayLength(pkey.polsB, pkey.nVars, 'pkey.polsB');
      checkArrayLength(pkey.polsC, pkey.nVars, 'pkey.polsC');
      checkArrayLength(pkey.hExps, pkey.domainSize + 1, 'pkey.hExps');
      for (const polynomials of [pkey.polsA!, pkey.polsB!, pkey.polsC!]) {
        for (const polynomial of polynomials) {
          if (polynomial === null || typeof polynomial !== 'object' || Array.isArray(polynomial))
            throw new Error('expected proving-key polynomial object');
          for (const key of Object.keys(polynomial))
            checkConstraintIndex(key, pkey.domainSize, 'proving-key constraint');
        }
      }
    }
    return { compact, domainBits };
  };
  const validateProvingInput = (pkey: ProvingKey, witness: Witness) => {
    if (pkey === null || typeof pkey !== 'object' || Array.isArray(pkey))
      throw new TypeError('"pkey" expected object, got type=' + typeof pkey);
    checkCount(pkey.nVars, 'pkey.nVars');
    checkCount(pkey.nPublic, 'pkey.nPublic', true);
    checkLimit(pkey.nVars, limits.maxVariables, 'pkey.nVars');
    if (pkey.nPublic >= pkey.nVars)
      throw new Error(`expected pkey.nPublic < pkey.nVars, got ${pkey.nPublic}`);
    const domainBits = checkedDomainBits(pkey.domainSize);
    if (pkey.domainBits !== domainBits)
      throw new Error(`expected pkey.domainBits === ${domainBits}, got ${pkey.domainBits}`);
    checkArrayLength(witness, pkey.nVars, 'witness');
    return validateProvingKey(pkey);
  };
  // TODO: cleanup more later
  const poly = {
    reduce(p: bigint[]) {
      while (p.length > 0 && p[p.length - 1] === _0n) p.pop();
      return p;
    },
    evaluateLagrangePolynomials(bits: number, t: bigint): bigint[] {
      return polyFr.lagrange.basis(t, 2 ** bits);
    },
  };
  type DomainFftCache = {
    m: number;
    difInv: (values: bigint[]) => bigint[];
    ditFwd: (values: bigint[]) => bigint[];
    shift: bigint;
    shiftBrp: bigint[];
    inv2M?: bigint;
    invShiftHalfBrp?: bigint[];
    bitrev?: Uint32Array;
  };
  const domainFftCache = new Map<number, DomainFftCache>();
  const getDomainFft = (bits: number): DomainFftCache => {
    let entry = domainFftCache.get(bits);
    if (entry) return entry;
    const m = 1 << bits;
    const invM = Fr.inv(BigInt(m));
    const shift =
      bits === roots.info.powerOfTwo ? Fr.mul(roots.info.G, roots.info.G) : roots.omega(bits + 1);
    const shiftBrp = new Array<bigint>(m);
    for (let i = 0, power = invM; i < m; i++, power = Fr.mul(power, shift)) {
      shiftBrp[reverseBits(i, bits)] = power;
    }
    entry = {
      m,
      difInv: FFTCore(Fr, { N: m, roots: roots.inverse(bits), dit: false, brp: false }),
      ditFwd: FFTCore(Fr, { N: m, roots: roots.roots(bits), dit: true, brp: false }),
      shift,
      shiftBrp,
    };
    domainFftCache.set(bits, entry);
    return entry;
  };
  const ensureLegacyFft = (entry: DomainFftCache, bits: number) => {
    if (entry.invShiftHalfBrp !== undefined) return;
    if (bits >= roots.info.powerOfTwo)
      throw new Error(`rootsOfUnity: wrong bits ${bits + 1} powerOfTwo=${roots.info.powerOfTwo}`);
    const m = entry.m;
    const inv2M = Fr.inv(BigInt(m * 2));
    const invShift = Fr.inv(entry.shift);
    const invShiftHalfBrp = new Array<bigint>(m);
    const bitrev = new Uint32Array(m);
    for (let i = 0, power = inv2M; i < m; i++, power = Fr.mul(power, invShift)) {
      const br = reverseBits(i, bits);
      bitrev[br] = i;
      invShiftHalfBrp[br] = power;
    }
    entry.inv2M = inv2M;
    entry.invShiftHalfBrp = invShiftHalfBrp;
    entry.bitrev = bitrev;
  };
  const reduceFrArray = (arr: bigint[]) => {
    for (let i = 0; i < arr.length; i++) {
      const v = arr[i];
      if (v >= FrOrder || v < _0n) arr[i] = Fr.create(v);
    }
    return arr;
  };
  const toCosetInplace = (arr: bigint[], fft: DomainFftCache) => {
    const { m, difInv, ditFwd, shiftBrp } = fft;
    difInv(arr);
    for (let j = 0; j < m; j++) arr[j] = Fr.mul(arr[j], shiftBrp[j]);
    return ditFwd(arr);
  };
  const computeHFromAB = (pA: bigint[], pB: bigint[], bits: number, compact: boolean): bigint[] => {
    const fft = getDomainFft(bits);
    const m = fft.m;
    const pAB = new Array<bigint>(m);
    for (let i = 0; i < m; i++) pAB[i] = Fr.mul(pA[i], pB[i]);
    if (compact) {
      // A(x)·B(x) − C(x) = H(x)·Z_H(x) evaluated on coset g·H without bit-reversals
      const Acos = toCosetInplace(pA, fft);
      const Bcos = toCosetInplace(pB, fft);
      const Ccos = toCosetInplace(pAB, fft);
      for (let i = 0; i < m; i++) Acos[i] = Fr.sub(Fr.mul(Acos[i], Bcos[i]), Ccos[i]);
      return Acos;
    }
    if (m < 2) throw new Error('wrong polynominal length');
    ensureLegacyFft(fft, bits);
    // Write A(x)B(x) = Q(x) + x^m·R(x) with deg(Q), deg(R) < m.
    // On H (x^m = 1): Q + R = pA * pB. On g·H (g^m = -1): Q - R = Acos * Bcos.
    // Thus H = (A*B - C).slice(m) = R = ((Q + R) - (Q - R)) / 2 in 6 size-m FFTs.
    const Acos = toCosetInplace(pA, fft);
    const Bcos = toCosetInplace(pB, fft);
    for (let i = 0; i < m; i++) Acos[i] = Fr.mul(Acos[i], Bcos[i]);
    fft.difInv(pAB);
    fft.difInv(Acos);
    const inv2M = fft.inv2M!;
    const invShiftHalfBrp = fft.invShiftHalfBrp!;
    const bitrev = fft.bitrev!;
    const out = new Array<bigint>(m);
    for (let j = 0; j < m; j++) {
      out[bitrev[j]] = Fr.sub(Fr.mul(pAB[j], inv2M), Fr.mul(Acos[j], invShiftHalfBrp[j]));
    }
    return poly.reduce(out);
  };
  function sumABC(
    size: number,
    weights: bigint[],
    A: Constraint[],
    B: Constraint[],
    C: Constraint[],
    transpose = false
  ) {
    function build(constraints: Constraint[]) {
      const res = new Array(size).fill(Fr.ZERO);
      for (let s = 0; s < weights.length; s++) {
        for (let c in constraints[s]) {
          // Setup stores sparse matrices by signal, while proving uses row-major proving-key matrices.
          const idx = transpose ? s : +c;
          res[idx] = Fr.add(
            res[idx],
            Fr.mul(transpose ? weights[+c] : weights[s], constraints[s][c])
          );
        }
      }
      return res;
    }
    return { pA: build(A), pB: build(B), pC: build(C) };
  }

  function calculateH(proof: ProvingKey, witness: Witness) {
    const m = proof.domainSize;
    const bits = log2(m);
    checkDomainBits(bits);
    if (proof.ccoefs) {
      const pA = new Array<bigint>(m).fill(_0n);
      const pB = new Array<bigint>(m).fill(_0n);
      const ccoefs = proof.ccoefs;
      for (let i = 0; i < ccoefs.length; i++) {
        const { matrix, constraint, signal, value } = ccoefs[i];
        if (matrix === 2) continue;
        const w = witness[signal];
        if (!hardenSideChannel && w === _0n) continue;
        if (matrix === 0) pA[constraint] += value * w;
        else pB[constraint] += value * w;
      }
      reduceFrArray(pA);
      reduceFrArray(pB);
      return computeHFromAB(pA, pB, bits, true);
    } else if (proof.polsA && proof.polsB && proof.polsC) {
      const buildEval = (constraints: Constraint[]) => {
        const res = new Array<bigint>(m).fill(_0n);
        for (let s = 0; s < witness.length; s++) {
          const w = witness[s];
          if (!hardenSideChannel && w === _0n) continue;
          const row = constraints[s];
          for (const c in row) res[+c] += row[c] * w;
        }
        return reduceFrArray(res);
      };
      const pA = buildEval(proof.polsA);
      const pB = buildEval(proof.polsB);
      return computeHFromAB(pA, pB, bits, false);
    }
    throw new Error('wrong proving key: no polynomials');
  }

  type PackedMatrix = {
    constraints: Uint32Array;
    signals: Uint32Array;
    values: bigint[];
  };
  type NonZeroPoints<P> = {
    indices: Uint32Array;
    points: P[];
  };
  type InternalPreparedProvingKey = {
    nVars: number;
    nPublic: number;
    domainBits: number;
    domainSize: number;
    compact: boolean;
    matA: PackedMatrix;
    matB: PackedMatrix;
    A: G1Point[];
    B1: G1Point[];
    B2: G2Point[];
    C_priv: G1Point[];
    hExps: G1Point[];
    Anz: NonZeroPoints<G1Point>;
    B1nz: NonZeroPoints<G1Point>;
    B2nz: NonZeroPoints<G2Point>;
    Cnz: NonZeroPoints<G1Point>;
    vk_alfa_1: G1Point;
    vk_beta_1: G1Point;
    vk_delta_1: G1Point;
    vk_beta_2: G2Point;
    vk_delta_2: G2Point;
  };
  type PrecomputeTable = ReturnType<typeof curve.utils.calcPairingPrecomputes>;
  type InternalPreparedVerificationKey = {
    nPublic: number;
    ic0: G1Point;
    icTail: G1Point[];
    icMsm?: (scalars: bigint[]) => G1Point;
    alphaBeta: Fp12;
    negGammaPrecomp: PrecomputeTable;
    negDeltaPrecomp: PrecomputeTable;
  };
  const preparedProvingKeys = new WeakMap<PreparedProvingKey, InternalPreparedProvingKey>();
  const preparedVerificationKeys = new WeakMap<
    PreparedVerificationKey,
    InternalPreparedVerificationKey
  >();

  const packNonZeroG1 = (points: G1Point[], indexOffset = 0): NonZeroPoints<G1Point> => {
    const idxs: number[] = [];
    const pts: G1Point[] = [];
    for (let i = 0; i < points.length; i++) {
      const p = points[i];
      if (!Fp.is0(p.Z)) {
        idxs.push(i + indexOffset);
        pts.push(p);
      }
    }
    return { indices: Uint32Array.from(idxs), points: pts };
  };
  const packNonZeroG2 = (points: G2Point[]): NonZeroPoints<G2Point> => {
    const idxs: number[] = [];
    const pts: G2Point[] = [];
    for (let i = 0; i < points.length; i++) {
      const p = points[i];
      if (!Fp2.is0(p.Z)) {
        idxs.push(i);
        pts.push(p);
      }
    }
    return { indices: Uint32Array.from(idxs), points: pts };
  };
  const evalPackedMatrix = (m: number, mat: PackedMatrix, witness: Witness): bigint[] => {
    const res = new Array<bigint>(m).fill(_0n);
    const { constraints, signals, values } = mat;
    for (let i = 0; i < constraints.length; i++) {
      const w = witness[signals[i]];
      if (!hardenSideChannel && w === _0n) continue;
      res[constraints[i]] += values[i] * w;
    }
    return reduceFrArray(res);
  };
  const selectNonZero = <P>(
    nz: NonZeroPoints<P>,
    witness: Witness,
    extraPt?: P,
    extraScalar?: bigint
  ) => {
    const pts: P[] = [];
    const scs: bigint[] = [];
    const { indices, points } = nz;
    for (let i = 0; i < indices.length; i++) {
      const w = witness[indices[i]];
      if (w === _0n) continue;
      pts.push(points[i]);
      scs.push(w);
    }
    if (extraPt !== undefined && extraScalar !== undefined && extraScalar !== _0n) {
      pts.push(extraPt);
      scs.push(extraScalar);
    }
    return { pts, scs };
  };
  const decodeSparsePoints = <R, P>(
    raw: (R | undefined)[],
    decode: (x: R) => P,
    witness: Witness,
    offset: number,
    isZero: (p: P) => boolean,
    extraPt?: P,
    extraScalar?: bigint
  ) => {
    const pts: P[] = [];
    const scs: bigint[] = [];
    for (let i = offset; i < raw.length; i++) {
      const w = witness[i];
      if (w === _0n) continue;
      const item = raw[i];
      if (!item) continue;
      const p = decode(item);
      if (isZero(p)) continue;
      pts.push(p);
      scs.push(w);
    }
    if (extraPt !== undefined && extraScalar !== undefined && extraScalar !== _0n) {
      pts.push(extraPt);
      scs.push(extraScalar);
    }
    return { pts, scs };
  };
  const computeCpubRaw = (rawIC: VerificationKey['IC'], publicSignals: Witness): G1Point => {
    let acc = G1c.decode(rawIC[0]);
    const pts: G1Point[] = [];
    const scs: bigint[] = [];
    for (let i = 0; i < publicSignals.length; i++) {
      const s = publicSignals[i];
      if (s === _0n) continue;
      const pt = G1c.decode(rawIC[i + 1]);
      if (Fp.is0(pt.Z)) continue;
      if (s === _1n) {
        acc = acc.add(pt);
        continue;
      }
      pts.push(pt);
      scs.push(s);
    }
    if (pts.length === 0) return acc;
    return acc.add(msmFast(G1, pts, scs));
  };
  const computeCpubPrepared = (
    prepared: InternalPreparedVerificationKey,
    publicSignals: Witness
  ): G1Point => {
    if (prepared.icTail.length === 0) return prepared.ic0;
    if (prepared.icMsm) return prepared.ic0.add(prepared.icMsm(publicSignals));
    let acc = prepared.ic0;
    const pts: G1Point[] = [];
    const scs: bigint[] = [];
    for (let i = 0; i < publicSignals.length; i++) {
      const s = publicSignals[i];
      if (s === _0n) continue;
      const pt = prepared.icTail[i];
      if (Fp.is0(pt.Z)) continue;
      if (s === _1n) {
        acc = acc.add(pt);
        continue;
      }
      pts.push(pt);
      scs.push(s);
    }
    if (pts.length === 0) return acc;
    return acc.add(msmFast(G1, pts, scs));
  };
  const utils = Object.freeze({ G1, G2, G1c, G2c } satisfies PointsWithCoders);
  // TODO: add other proofs, which re-use many polynomial operations
  // * We don't export alfabeta_12! It is only used for optimization, and is specific to
  //   pairing implementation (different values after final exponentiation).
  // * We accept raw circuit json here, no need for Circuit object!
  return Object.freeze({
    utils: utils,
    groth: Object.freeze({
      setup(circuit: CircuitInfo, rnd: RandFn = randomBytes) {
        // Sizes
        const { domainBits, domainSize, nPublic } = validateCircuit(circuit);
        const nConstraints = circuit.constraints.length;
        const maxH = domainSize + 1;
        // Toxic
        let t = Fr.ZERO;
        let zt = Fr.ZERO;
        for (let attempt = 0; attempt < MAX_TOXIC_T_ATTEMPTS; attempt++) {
          const candidate = Frandom(rnd);
          if (Fr.is0(candidate)) continue;
          const candidateZt = Fr.sub(Fr.pow(candidate, BigInt(domainSize)), Fr.ONE);
          if (Fr.is0(candidateZt)) continue;
          t = candidate;
          zt = candidateZt;
          break;
        }
        if (Fr.is0(t))
          throw new Error(
            `failed to sample toxic t outside the evaluation domain after ${MAX_TOXIC_T_ATTEMPTS} attempts`
          );
        const toxic = {
          t,
          kalfa: Frandom(rnd),
          kbeta: Frandom(rnd),
          kgamma: Frandom(rnd),
          kdelta: Frandom(rnd),
        };
        // Zero toxic scalars make degenerate setup data and currently hit inverse paths for gamma/delta.
        for (const [k, v] of Object.entries(toxic))
          if (Fr.is0(v)) throw new Error(`expected non-zero toxic ${k}`);
        // G1
        const alfaP1 = G1c.encode(G1.BASE.multiplyUnsafe(Fr.create(toxic.kalfa)));
        const betaP1 = G1c.encode(G1.BASE.multiplyUnsafe(Fr.create(toxic.kbeta)));
        const deltaP1 = G1c.encode(G1.BASE.multiplyUnsafe(Fr.create(toxic.kdelta)));
        // G2
        const betaP2 = G2c.encode(G2.BASE.multiplyUnsafe(Fr.create(toxic.kbeta)));
        const deltaP2 = G2c.encode(G2.BASE.multiplyUnsafe(Fr.create(toxic.kdelta)));
        const gammaP2 = G2c.encode(G2.BASE.multiplyUnsafe(Fr.create(toxic.kgamma)));
        // Pols
        const pols: Constraint[][] = [0, 1, 2].map((side) =>
          Array.from({ length: circuit.nVars }, (_, s) =>
            Object.fromEntries(
              circuit.constraints
                .map((constraint, c) => [c, constraint[side]?.[s]])
                .filter(([, v]) => v !== undefined)
                .map(([c, v]) => [c, BigInt(v)])
            )
          )
        );
        const [polsA, polsB, polsC] = pols;
        for (let i = 0; i < circuit.nPubInputs + circuit.nOutputs + 1; i++)
          polsA[i][nConstraints + i] = Fr.ONE;
        // Evaluate
        const u = poly.evaluateLagrangePolynomials(domainBits, toxic.t);
        const { pA, pB, pC } = sumABC(circuit.nVars, u, polsA, polsB, polsC, true);
        // C
        const C = new Array(circuit.nVars);
        const invDelta = Fr.inv(toxic.kdelta);
        for (let s = nPublic + 1; s < circuit.nVars; s++) {
          C[s] = G1c.encode(
            G1.BASE.multiplyUnsafe(
              Fr.mul(
                invDelta,
                Fr.add(Fr.add(Fr.mul(pA[s], toxic.kbeta), Fr.mul(pB[s], toxic.kalfa)), pC[s])
              )
            )
          );
        }
        // IC
        const IC = [];
        const invGamma = Fr.inv(toxic.kgamma);
        for (let s = 0; s <= nPublic; s++) {
          IC.push(
            G1c.encode(
              G1.BASE.multiplyUnsafe(
                Fr.mul(
                  invGamma,
                  Fr.add(Fr.add(Fr.mul(pA[s], toxic.kbeta), Fr.mul(pB[s], toxic.kalfa)), pC[s])
                )
              )
            )
          );
        }
        // hExps
        const zod = Fr.mul(invDelta, zt);
        const hExps = [G1c.encode(G1.BASE.multiplyUnsafe(zod))];
        for (let i = 1, eT = toxic.t; i < maxH; i++, eT = Fr.mul(eT, toxic.t))
          hExps.push(G1c.encode(G1.BASE.multiplyUnsafe(Fr.mul(eT, zod))));

        const pkey: ProvingKey = {
          protocol: 'groth',
          nVars: circuit.nVars,
          nPublic,
          domainBits,
          domainSize,
          // Polynominals
          polsA,
          polsB,
          polsC,
          //
          A: Array.from({ length: circuit.nVars }, (_, j) => G1.BASE.multiplyUnsafe(pA[j])).map(
            G1c.encode
          ),
          B1: Array.from({ length: circuit.nVars }, (_, j) => G1.BASE.multiplyUnsafe(pB[j])).map(
            G1c.encode
          ),
          B2: Array.from({ length: circuit.nVars }, (_, j) => G2.BASE.multiplyUnsafe(pB[j])).map(
            G2c.encode
          ),
          C,
          //
          vk_alfa_1: alfaP1,
          vk_beta_1: betaP1,
          vk_delta_1: deltaP1,
          vk_beta_2: betaP2,
          vk_delta_2: deltaP2,
          //
          hExps,
        };
        const vkey: VerificationKey = {
          protocol: 'groth',
          nPublic: circuit.nPubInputs + circuit.nOutputs,
          IC,
          //
          vk_alfa_1: alfaP1,
          vk_beta_2: betaP2,
          vk_gamma_2: gammaP2,
          vk_delta_2: deltaP2,
        };
        return {
          pkey,
          vkey,
          toxic: opts.unsafePreserveToxic ? toxic : undefined,
        };
      },
      prepareProvingKey(pkey: ProvingKey): PreparedProvingKey {
        const { compact, domainBits } = validateProvingKey(pkey);
        const cOffset = pkey.nPublic + 1;
        const aC: number[] = [];
        const aS: number[] = [];
        const aV: bigint[] = [];
        const bC: number[] = [];
        const bS: number[] = [];
        const bV: bigint[] = [];
        if (compact) {
          for (const { matrix, constraint, signal, value } of pkey.ccoefs!) {
            if (matrix === 0) {
              aC.push(constraint);
              aS.push(signal);
              aV.push(value);
            } else if (matrix === 1) {
              bC.push(constraint);
              bS.push(signal);
              bV.push(value);
            }
          }
        } else {
          const packLegacy = (pols: Constraint[], cs: number[], ss: number[], vs: bigint[]) => {
            for (let s = 0; s < pols.length; s++) {
              const row = pols[s];
              for (const c in row) {
                cs.push(+c);
                ss.push(s);
                vs.push(row[c]);
              }
            }
          };
          packLegacy(pkey.polsA!, aC, aS, aV);
          packLegacy(pkey.polsB!, bC, bS, bV);
        }
        const A = pkey.A.map(G1c.decode);
        const B1 = pkey.B1.map(G1c.decode);
        const B2 = pkey.B2.map(G2c.decode);
        const C_priv = pkey.C.slice(cOffset).map(G1c.decode);
        const hExps = pkey.hExps.map(G1c.decode);
        const internal: InternalPreparedProvingKey = {
          nVars: pkey.nVars,
          nPublic: pkey.nPublic,
          domainBits,
          domainSize: pkey.domainSize,
          compact,
          matA: { constraints: Uint32Array.from(aC), signals: Uint32Array.from(aS), values: aV },
          matB: { constraints: Uint32Array.from(bC), signals: Uint32Array.from(bS), values: bV },
          A,
          B1,
          B2,
          C_priv,
          hExps,
          Anz: packNonZeroG1(A),
          B1nz: packNonZeroG1(B1),
          B2nz: packNonZeroG2(B2),
          Cnz: packNonZeroG1(C_priv, cOffset),
          vk_alfa_1: G1c.decode(pkey.vk_alfa_1),
          vk_beta_1: G1c.decode(pkey.vk_beta_1),
          vk_delta_1: G1c.decode(pkey.vk_delta_1),
          vk_beta_2: G2c.decode(pkey.vk_beta_2),
          vk_delta_2: G2c.decode(pkey.vk_delta_2),
        };
        const handle: PreparedProvingKey = Object.freeze({
          protocol: 'groth',
          nVars: pkey.nVars,
          nPublic: pkey.nPublic,
          domainBits,
          domainSize: pkey.domainSize,
        });
        preparedProvingKeys.set(handle, internal);
        allPreparedProvingKeys.add(handle);
        return handle;
      },
      prepareVerificationKey(vkey: VerificationKey): PreparedVerificationKey {
        if (vkey === null || typeof vkey !== 'object' || Array.isArray(vkey))
          throw new TypeError('"vkey" expected object, got type=' + typeof vkey);
        if (
          !Number.isSafeInteger(vkey.nPublic) ||
          vkey.nPublic < 0 ||
          !Array.isArray(vkey.IC) ||
          vkey.IC.length !== vkey.nPublic + 1
        )
          throw new Error('invalid verification key');
        const icPoints = vkey.IC.map(G1c.decode);
        for (const p of icPoints) p.assertValidity();
        const vk_alfa_1 = G1c.decode(vkey.vk_alfa_1);
        const vk_beta_2 = G2c.decode(vkey.vk_beta_2);
        const vk_gamma_2 = G2c.decode(vkey.vk_gamma_2);
        const vk_delta_2 = G2c.decode(vkey.vk_delta_2);
        if (
          Fp.is0(vk_alfa_1.Z) ||
          Fp2.is0(vk_beta_2.Z) ||
          Fp2.is0(vk_gamma_2.Z) ||
          Fp2.is0(vk_delta_2.Z)
        )
          throw new Error('pairing is not available for ZERO point');
        vk_alfa_1.assertValidity();
        vk_beta_2.assertValidity();
        vk_gamma_2.assertValidity();
        vk_delta_2.assertValidity();
        const ic0 = icPoints[0];
        const icTail = icPoints.slice(1);
        const icMsm =
          icTail.length > 0 && icTail.length <= 256
            ? interleavedMSMUnsafe(G1, icTail, 4)
            : undefined;
        const alphaBeta = curve.pairing(vk_alfa_1, vk_beta_2, true);
        const negGammaPrecomp = curve.utils.calcPairingPrecomputes(vk_gamma_2.negate());
        const negDeltaPrecomp = curve.utils.calcPairingPrecomputes(vk_delta_2.negate());
        const internal: InternalPreparedVerificationKey = {
          nPublic: vkey.nPublic,
          ic0,
          icTail,
          icMsm,
          alphaBeta,
          negGammaPrecomp,
          negDeltaPrecomp,
        };
        const handle: PreparedVerificationKey = Object.freeze({
          protocol: 'groth',
          nPublic: vkey.nPublic,
        });
        preparedVerificationKeys.set(handle, internal);
        allPreparedVerificationKeys.add(handle);
        return handle;
      },
      async createProof(
        pkey: ProvingKey | PreparedProvingKey,
        witness: Witness,
        rnd: RandFn = randomBytes
      ): Promise<ProofWithSignals> {
        const prepared =
          pkey !== null && typeof pkey === 'object'
            ? preparedProvingKeys.get(pkey as PreparedProvingKey)
            : undefined;
        if (
          !prepared &&
          pkey !== null &&
          typeof pkey === 'object' &&
          allPreparedProvingKeys.has(pkey)
        )
          throw new Error('prepared proving key belongs to a different snark instance');

        let nPublic: number;
        let cOffset: number;
        let vk_alfa_1: G1Point;
        let vk_beta_1: G1Point;
        let vk_beta_2: G2Point;
        let vk_delta_1: G1Point;
        let vk_delta_2: G2Point;

        if (prepared) {
          checkArrayLength(witness, prepared.nVars, 'witness');
          nPublic = prepared.nPublic;
          cOffset = nPublic + 1;
          ({ vk_alfa_1, vk_beta_1, vk_beta_2, vk_delta_1, vk_delta_2 } = prepared);
        } else {
          const rawPkey = pkey as ProvingKey;
          validateProvingInput(rawPkey, witness);
          nPublic = rawPkey.nPublic;
          cOffset = nPublic + 1;
          vk_alfa_1 = G1c.decode(rawPkey.vk_alfa_1);
          vk_beta_1 = G1c.decode(rawPkey.vk_beta_1);
          vk_beta_2 = G2c.decode(rawPkey.vk_beta_2);
          vk_delta_1 = G1c.decode(rawPkey.vk_delta_1);
          vk_delta_2 = G2c.decode(rawPkey.vk_delta_2);
        }

        const normWitness = new Array<bigint>(witness.length);
        for (let i = 0; i < witness.length; i++) {
          const w = witness[i];
          normWitness[i] = typeof w === 'bigint' && w >= _0n && w < FrOrder ? w : Fr.create(w);
        }
        witness = normWitness;

        // Blinding salt for zero-knowledge
        const r = Frandom(rnd);
        const s = Frandom(rnd);
        const foldG1Delta = !hasCustomG1msm && !hardenSideChannel;
        const foldG2Delta = !hasCustomG2msm && !hardenSideChannel;

        let pi_a_promise: G1Point | Promise<G1Point>;
        let pi_b_promise: G2Point | Promise<G2Point>;
        let pib1n_promise: G1Point | Promise<G1Point>;
        let pi_c_promise: G1Point | Promise<G1Point>;

        if (prepared) {
          if (hardenSideChannel) {
            pi_a_promise = G1msm(prepared.A, witness);
            pi_b_promise = G2msm(prepared.B2, witness);
            pib1n_promise = G1msm(prepared.B1, witness);
            const pA = evalPackedMatrix(prepared.domainSize, prepared.matA, witness);
            const pB = evalPackedMatrix(prepared.domainSize, prepared.matB, witness);
            const h = computeHFromAB(pA, pB, prepared.domainBits, prepared.compact);
            pi_c_promise = G1msm(
              prepared.C_priv.concat(prepared.hExps.slice(0, h.length)),
              witness.slice(cOffset).concat(h)
            );
          } else {
            const aIn = selectNonZero(
              prepared.Anz,
              witness,
              foldG1Delta ? vk_delta_1 : undefined,
              r
            );
            const b2In = selectNonZero(
              prepared.B2nz,
              witness,
              foldG2Delta ? vk_delta_2 : undefined,
              s
            );
            const b1In = selectNonZero(prepared.B1nz, witness);
            pi_a_promise = G1msm(aIn.pts, aIn.scs);
            pi_b_promise = G2msm(b2In.pts, b2In.scs);
            pib1n_promise = G1msm(b1In.pts, b1In.scs);
            const pA = evalPackedMatrix(prepared.domainSize, prepared.matA, witness);
            const pB = evalPackedMatrix(prepared.domainSize, prepared.matB, witness);
            const h = computeHFromAB(pA, pB, prepared.domainBits, prepared.compact);
            const cIn = selectNonZero(prepared.Cnz, witness);
            for (let i = 0; i < h.length; i++) {
              const hi = h[i];
              if (hi === _0n) continue;
              const hp = prepared.hExps[i];
              if (Fp.is0(hp.Z)) continue;
              cIn.pts.push(hp);
              cIn.scs.push(hi);
            }
            pi_c_promise = G1msm(cIn.pts, cIn.scs);
          }
        } else {
          const rawPkey = pkey as ProvingKey;
          if (hardenSideChannel) {
            const A = rawPkey.A.map(G1c.decode);
            const B1 = rawPkey.B1.map(G1c.decode);
            const B2 = rawPkey.B2.map(G2c.decode);
            const C_priv = rawPkey.C.slice(cOffset).map(G1c.decode);
            pi_a_promise = G1msm(A, witness);
            pi_b_promise = G2msm(B2, witness);
            pib1n_promise = G1msm(B1, witness);
            const h = calculateH(rawPkey, witness);
            const hExps = rawPkey.hExps.slice(0, h.length).map(G1c.decode);
            pi_c_promise = G1msm(C_priv.concat(hExps), witness.slice(cOffset).concat(h));
          } else {
            const isG1Zero = (p: G1Point) => Fp.is0(p.Z);
            const isG2Zero = (p: G2Point) => Fp2.is0(p.Z);
            const aIn = decodeSparsePoints(
              rawPkey.A,
              G1c.decode,
              witness,
              0,
              isG1Zero,
              foldG1Delta ? vk_delta_1 : undefined,
              r
            );
            const b2In = decodeSparsePoints(
              rawPkey.B2,
              G2c.decode,
              witness,
              0,
              isG2Zero,
              foldG2Delta ? vk_delta_2 : undefined,
              s
            );
            const b1In = decodeSparsePoints(rawPkey.B1, G1c.decode, witness, 0, isG1Zero);
            pi_a_promise = G1msm(aIn.pts, aIn.scs);
            pi_b_promise = G2msm(b2In.pts, b2In.scs);
            pib1n_promise = G1msm(b1In.pts, b1In.scs);
            const h = calculateH(rawPkey, witness);
            const cIn = decodeSparsePoints(rawPkey.C, G1c.decode, witness, cOffset, isG1Zero);
            for (let i = 0; i < h.length; i++) {
              const hi = h[i];
              if (hi === _0n) continue;
              const rawH = rawPkey.hExps[i];
              if (!rawH) continue;
              const hp = G1c.decode(rawH);
              if (Fp.is0(hp.Z)) continue;
              cIn.pts.push(hp);
              cIn.scs.push(hi);
            }
            pi_c_promise = G1msm(cIn.pts, cIn.scs);
          }
        }

        const [pi_a_msm, pi_b_msm, pib1n_msm, pi_c_msm] = await Promise.all([
          pi_a_promise,
          pi_b_promise,
          pib1n_promise,
          pi_c_promise,
        ]);
        // pi_a = WITNESS_A + alfa1 + delta1*r
        const pi_a = foldG1Delta
          ? pi_a_msm.add(vk_alfa_1)
          : pi_a_msm.add(vk_alfa_1).add(vk_delta_1.multiplyUnsafe(r));
        // pi_b = WITNESS_B + beta2 + delta2*s
        const pi_b = foldG2Delta
          ? pi_b_msm.add(vk_beta_2)
          : pi_b_msm.add(vk_beta_2).add(vk_delta_2.multiplyUnsafe(s));
        // r * (WITNESS_B1 + beta1 + delta1*s) - r*s*delta1 == r * (WITNESS_B1 + beta1)
        const b1Sum = pib1n_msm.add(vk_beta_1);
        const pi_c = pi_c_msm.add(mulAddUnsafe(G1, [pi_a, b1Sum], [s, r]));
        return {
          proof: {
            protocol: 'groth',
            pi_a: G1c.encode(pi_a),
            pi_b: G2c.encode(pi_b),
            pi_c: G1c.encode(pi_c),
          },
          publicSignals: witness.slice(1, cOffset),
        };
      },
      verifyProof(
        vkey: VerificationKey | PreparedVerificationKey,
        proofWithSignals: ProofWithSignals
      ): boolean {
        try {
          if (
            proofWithSignals === null ||
            typeof proofWithSignals !== 'object' ||
            vkey === null ||
            typeof vkey !== 'object'
          )
            return false;
          const { proof, publicSignals, commitments } = proofWithSignals;
          if (proof === null || typeof proof !== 'object' || proof.protocol !== 'groth')
            return false;
          const prepared = preparedVerificationKeys.get(vkey as PreparedVerificationKey);
          if (!prepared && allPreparedVerificationKeys.has(vkey)) return false;

          const nPublic = prepared ? prepared.nPublic : (vkey as VerificationKey).nPublic;
          if (
            !Number.isSafeInteger(nPublic) ||
            nPublic < 0 ||
            !Array.isArray(publicSignals) ||
            publicSignals.length !== nPublic ||
            !publicSignals.every(isCanonicalFr)
          )
            return false;
          if (!prepared) {
            const rawVkey = vkey as VerificationKey;
            if (!Array.isArray(rawVkey.IC) || rawVkey.IC.length !== nPublic + 1) return false;
          }

          const piA = decodeCanonicalG1(proof.pi_a);
          const piB = decodeCanonicalG2(proof.pi_b);
          const piC = decodeCanonicalG1(proof.pi_c);
          if (Fp.is0(piA.Z) || Fp2.is0(piB.Z) || Fp.is0(piC.Z)) return false;
          piA.assertValidity();
          piC.assertValidity();

          let cpub = prepared
            ? computeCpubPrepared(prepared, publicSignals)
            : computeCpubRaw((vkey as VerificationKey).IC, publicSignals);
          if (commitments !== undefined) {
            if (!Array.isArray(commitments)) return false;
            for (const commitment of commitments) {
              const point = decodeCanonicalG1(commitment);
              point.assertValidity();
              cpub = cpub.add(point);
            }
          }
          if (Fp.is0(cpub.Z)) return false;

          if (prepared) {
            piB.assertValidity();
            cpub.assertValidity();
            const piAa = piA.toAffine();
            const cpubA = cpub.toAffine();
            const piCa = piC.toAffine();
            const piBPrecomp = curve.utils.calcPairingPrecomputes(piB);
            const res = Fp12.finalExponentiate(
              curve.millerLoopBatch([
                [piBPrecomp, piAa.x, piAa.y],
                [prepared.negGammaPrecomp, cpubA.x, cpubA.y],
                [prepared.negDeltaPrecomp, piCa.x, piCa.y],
              ])
            );
            return Fp12.eql(res, prepared.alphaBeta);
          }

          const rawVkey = vkey as VerificationKey;
          // old e(pi_a, pi_b) = alfa_beta * e(cpub, gamma_2) * e(pi_c, delta_2)
          // new: e(-pi_a, pi_b) * e(cpub, gamma_2) * e(pi_c, delta_2) * e(alfa_1, beta_2) = 1
          // Major difference: old version uses pre-computed alfa_beta,
          // but this makes it incompatible with noble, because we use cyclomatic exp
          // (Fp12 values different even if math is same).
          // pairingBatch validates every proof point's curve and subgroup membership.
          const newRes = curve.pairingBatch([
            { g1: piA.negate(), g2: piB },
            { g1: cpub, g2: G2c.decode(rawVkey.vk_gamma_2) },
            { g1: piC, g2: G2c.decode(rawVkey.vk_delta_2) },
            { g1: G1c.decode(rawVkey.vk_alfa_1), g2: G2c.decode(rawVkey.vk_beta_2) },
          ]);
          return Fp12.eql(newRes, Fp12.ONE);
        } catch {
          return false;
        }
      },
    }),
  });
}

/**
 * ZK Snarks over bn254 (aka bn128) curve.
 * @example
 * Build the bundled bn254 helpers and run a tiny self-contained Groth16 round-trip.
 * ```ts
 * import { bn254, type CircuitInfo } from 'micro-zk-proofs';
 * const circuit: CircuitInfo = {
 *   nVars: 2,
 *   nPubInputs: 0,
 *   nOutputs: 0,
 *   constraints: [[{}, {}, {}]],
 * };
 * const setup = bn254.groth.setup(circuit);
 * const proof = await bn254.groth.createProof(setup.pkey, [1n, 0n]);
 * bn254.groth.verifyProof(setup.vkey, proof);
 * ```
 */
export const bn254: SnarkConstructorOutput = /* @__PURE__ */ buildSnark(nobleBn254, {});
// NOTE: this is unsafe and may not work (untested for now)
//export const bls12_381 = buildSnark(nobleBls12, {});
