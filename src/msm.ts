/**
 * MSM - Multi Scalar Multiplication. Done in parallel using micro-wrkr.
 * MSM is a fast algorithm to add & multiply many elliptic curve points at once.
 * @module
 */
import { mulAddUnsafe } from '@noble/curves/abstract/curve.js';
import { type IField } from '@noble/curves/abstract/modular.js';
import type {
  WeierstrassPointCons as ProjConstructor,
  WeierstrassPoint as ProjPointType,
} from '@noble/curves/abstract/weierstrass.js';
import { bn254 } from '@noble/curves/bn254.js';
import { wrkr } from 'micro-wrkr';
import type { Handlers, MSMInput } from './msm-worker.ts';

const _0n = /* @__PURE__ */ BigInt(0);
const _1n = /* @__PURE__ */ BigInt(1);

/**
 * Fast variable-time multi-scalar multiplication optimized for Groth16 witnesses.
 * Skips zero points/scalars, fast-paths `1` and `-1`, routes small batches to
 * Strauss-Shamir (`mulAddUnsafe`), and uses signed-digit zero-skipping Pippenger
 * for larger batches.
 * @param Point - Projective point constructor.
 * @param points - Curve points to multiply.
 * @param scalars - Scalar multipliers, same length as `points`.
 * @returns Combined MSM result point.
 */
export function msmFast<T>(
  Point: ProjConstructor<T>,
  points: ProjPointType<T>[],
  scalars: bigint[]
): ProjPointType<T> {
  const len = points.length;
  if (len !== scalars.length)
    throw new Error('arrays of points and scalars must have equal length');
  if (len === 0) return Point.ZERO;
  const Fn = Point.Fn;
  const Fp = Point.Fp;
  const negOne = Fn.ORDER - _1n;
  let acc: ProjPointType<T> | undefined;
  const pts: ProjPointType<T>[] = [];
  const scs: bigint[] = [];
  let maxScalar = _0n;
  for (let i = 0; i < len; i++) {
    const p = points[i];
    if (!(p instanceof Point)) throw new Error('invalid point at index ' + i);
    const s = scalars[i];
    if (!Fn.isValid(s)) throw new Error('invalid scalar at index ' + i);
    if (s === _0n || Fp.is0(p.Z)) continue;
    if (s === _1n) {
      acc = acc === undefined ? p : acc.add(p);
      continue;
    }
    if (s === negOne) {
      const neg = p.negate();
      acc = acc === undefined ? neg : acc.add(neg);
      continue;
    }
    pts.push(p);
    scs.push(s);
    if (s > maxScalar) maxScalar = s;
  }
  const n = pts.length;
  if (n === 0) return acc ?? Point.ZERO;
  let res: ProjPointType<T>;
  if (n <= 64) {
    res = mulAddUnsafe(Point, pts, scs);
  } else {
    const wbits = 31 - Math.clz32(n);
    // Signed buckets have size 2^(w-1); cap w <= 15 so digits fit in Int16Array.
    const w = Math.max(2, Math.min(15, wbits > 10 ? wbits - 2 : wbits - 1));
    const size = 1 << w;
    const half = size >>> 1;
    const mask = BigInt(size - 1);
    const shift = BigInt(w);
    const maxBits = maxScalar.toString(2).length;
    const numWindows = Math.ceil((maxBits + 1) / w);
    const digits = new Int16Array(numWindows * n);
    for (let j = 0; j < n; j++) {
      let s = scs[j];
      for (let win = 0; s !== _0n; win++) {
        let d = Number(s & mask);
        s >>= shift;
        if (d > half) {
          d -= size;
          s += _1n;
        }
        digits[win * n + j] = d;
      }
    }
    const buckets: (ProjPointType<T> | undefined)[] = new Array(half + 1);
    let sum: ProjPointType<T> | undefined;
    for (let win = numWindows - 1; win >= 0; win--) {
      if (sum !== undefined) {
        for (let k = 0; k < w; k++) sum = sum.double();
      }
      buckets.fill(undefined);
      const base = win * n;
      for (let j = 0; j < n; j++) {
        const d = digits[base + j];
        if (d === 0) continue;
        const idx = d > 0 ? d : -d;
        const pt = d > 0 ? pts[j] : pts[j].negate();
        const cur = buckets[idx];
        buckets[idx] = cur === undefined ? pt : cur.add(pt);
      }
      let sumI: ProjPointType<T> | undefined;
      let resI: ProjPointType<T> | undefined;
      for (let idx = half; idx > 0; idx--) {
        const b = buckets[idx];
        if (b !== undefined) sumI = sumI === undefined ? b : sumI.add(b);
        if (sumI !== undefined) resI = resI === undefined ? sumI : resI.add(sumI);
      }
      if (resI !== undefined) sum = sum === undefined ? resI : sum.add(resI);
    }
    res = sum ?? Point.ZERO;
  }
  return acc === undefined ? res : acc.add(res);
}

function reducePoint<T>(p: ProjConstructor<T>) {
  const Fp = p.Fp;
  return (lst: ProjPointType<T>[]) => {
    let acc: ProjPointType<T> | undefined;
    for (let i = 0; i < lst.length; i++) {
      const item = lst[i];
      if (Fp.is0(item.Z)) continue;
      const cur = new p(item.X, item.Y, item.Z);
      acc = acc === undefined ? cur : acc.add(cur);
    }
    return acc ?? p.ZERO;
  };
}

function wrapWorkerMSM<T>(
  Point: ProjConstructor<T>,
  raw: (input: MSMInput<T>[], threads?: number) => Promise<ProjPointType<T>>,
  localThreshold: number,
  minChunk: number
) {
  return async (input: MSMInput<T>[], threads?: number): Promise<ProjPointType<T>> => {
    const len = input.length;
    if (len === 0) return Point.ZERO;
    if (threads === undefined && len <= localThreshold) {
      const points = new Array<ProjPointType<T>>(len);
      const scalars = new Array<bigint>(len);
      for (let i = 0; i < len; i++) {
        const pt = input[i].point as any;
        points[i] = pt instanceof Point ? pt : new Point(pt.X, pt.Y, pt.Z);
        scalars[i] = input[i].scalar;
      }
      return msmFast(Point, points, scalars);
    }
    const targetThreads = threads !== undefined ? threads : Math.max(1, Math.ceil(len / minChunk));
    return raw(input, targetThreads);
  };
}

/**
 * Initializes batched MSM workers and reduction helpers.
 * @returns Worker methods together with a `terminate()` hook.
 * @example
 * Create the bn254 worker pool and terminate it when the batch work is done.
 * ```ts
 * const ctx = initMSM();
 * ctx.terminate();
 * ```
 */
export function initMSM(): { methods: any; terminate: () => void } {
  const { methods, terminate } = wrkr.initBatch<Handlers>(
    () => new Worker(new URL('./msm-worker.js', import.meta.url), { type: 'module' }),
    {
      bn254_msmG1: reducePoint(bn254.G1.Point),
      bn254_msmG2: reducePoint(bn254.G2.Point),
    }
  );
  return {
    methods: {
      bn254_msmG1: wrapWorkerMSM(bn254.G1.Point, methods.bn254_msmG1, 16, 16),
      bn254_msmG2: wrapWorkerMSM(bn254.G2.Point, methods.bn254_msmG2, 4, 4),
    },
    terminate,
  };
}

/** Options for adapting custom MSM implementations. */
export type ModifyArgsOpts = {
  /**
   * Reduce data-dependent leakage by preserving zero-scalar entries.
   * Defaults to `false` to retain sparse-MSM performance.
   */
  hardenSideChannel?: boolean;
};

/**
 * Adapts a worker MSM function into the point-array/scalar-array shape used by Groth16.
 * @param field - Scalar field used to validate scalars and identify zero values.
 * @param point - Projective point constructor for normalization.
 * @param fn - Worker-backed MSM implementation.
 * @param opts - Optional side-channel hardening policy.
 * @returns Helper that accepts separate point and scalar arrays.
 * @example
 * Wrap a worker MSM function so Groth16 can call it with separate point and scalar arrays.
 * ```ts
 * const { bn254 } = await import('@noble/curves/bn254.js');
 * const workerMsm = async () => bn254.G1.Point.ZERO;
 * const msm = modifyArgs(bn254.fields.Fr, bn254.G1.Point, workerMsm);
 * await msm([bn254.G1.Point.BASE], [1n]);
 * ```
 */
export function modifyArgs<T>(
  field: IField<bigint>,
  point: ProjConstructor<T>,
  fn: (input: MSMInput<T>[]) => Promise<ProjPointType<T>>,
  opts: ModifyArgsOpts = {}
): (points: ProjPointType<T>[], scalars: bigint[]) => Promise<ProjPointType<T>> {
  return async (points: ProjPointType<T>[], scalars: bigint[]): Promise<ProjPointType<T>> => {
    if (points.length !== scalars.length) throw new Error('points.length !== scalars.length');
    const Fp = point.Fp;
    const input: MSMInput<T>[] = [];
    for (let i = 0; i < points.length; i++) {
      const scalar = scalars[i];
      if (!field.isValid(scalar)) throw new Error(`invalid scalar at index ${i}`);
      const pt = points[i];
      if (!opts.hardenSideChannel && (field.is0(scalar) || Fp.is0(pt.Z))) continue;
      input.push({ point: pt, scalar });
    }
    // NOTE: buildGroth accepts curve and can be build with different version of @noble/curves,
    // so we convert it here.
    const res = (await fn(input)) as any;
    return res instanceof point
      ? res
      : res.X !== undefined
        ? new point(res.X, res.Y, res.Z)
        : new point(res.px, res.py, res.pz);
  };
}
