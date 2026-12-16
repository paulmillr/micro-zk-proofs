import { pippenger } from '@noble/curves/abstract/curve.js';
import { bn254 } from '@noble/curves/bn254.js';
import { keccakprg } from '@noble/hashes/sha3-addons.js';
import { utf8ToBytes } from '@noble/hashes/utils.js';
import { describe, it } from '@paulmillr/jsbt/test.js';
import { deepStrictEqual, rejects, throws } from 'node:assert';
import * as zkp from '../index.js';
import * as msm from '../msm.js';
import { generateWitness } from '../witness.js';
import circuitSum from './vectors/sum-circuit.json' with { type: 'json' };

const prg = (seed) => {
  const p = keccakprg();
  p.addEntropy(utf8ToBytes(seed));
  const randomBytes = (len) => p.randomBytes(len);
  return randomBytes;
};

describe('MSM', () => {
  it('Basic', async () => {
    const { methods, terminate } = msm.initMSM();
    const res = await methods.bn254_msmG1([
      { scalar: 1n, point: bn254.G1.Point.BASE },
      { scalar: 2n, point: bn254.G1.Point.BASE },
    ]);
    deepStrictEqual(res.equals(bn254.G1.Point.BASE.multiply(3n)), true);
    terminate();
  });

  it('supports opt-in side-channel hardening', async () => {
    const calls = [];
    const backend = async (input) => {
      calls.push(input);
      return bn254.G1.Point.ZERO;
    };
    const points = [bn254.G1.Point.BASE, bn254.G1.Point.BASE];
    const scalars = [0n, 1n];

    const optimized = msm.modifyArgs(bn254.fields.Fr, bn254.G1.Point, backend);
    await optimized(points, scalars);
    deepStrictEqual(
      calls[0].map(({ scalar }) => scalar),
      [1n]
    );

    const hardened = msm.modifyArgs(bn254.fields.Fr, bn254.G1.Point, backend, {
      hardenSideChannel: true,
    });
    await hardened(points, scalars);
    deepStrictEqual(
      calls[1].map(({ scalar }) => scalar),
      [0n, 1n]
    );
    await rejects(() => hardened(points, [0n, bn254.fields.Fr.ORDER]), /invalid scalar at index 1/);
  });

  // TODO: split benchmarking into separate test/bench.ts file
  it('proof', async () => {
    const randomBytesSetup = prg('groth16-setup');
    const { methods, terminate } = msm.initMSM();

    const groth16 = zkp.buildSnark(bn254).groth;
    const setup = groth16.setup(circuitSum, randomBytesSetup);
    const witness = generateWitness(circuitSum, { unsafeAllowJsEvalCircuit: true })({
      a: '33',
      b: '34',
    });
    const zeroWitness = generateWitness(circuitSum, { unsafeAllowJsEvalCircuit: true })({
      a: '0',
      b: '0',
    });
    const hardenedInputs = [];
    const hardenedGroth = zkp.buildSnark(bn254, {
      G1msm: async (input) => {
        hardenedInputs.push(input.map(({ scalar }) => scalar));
        return bn254.G1.Point.ZERO;
      },
      G2msm: async (input) => {
        hardenedInputs.push(input.map(({ scalar }) => scalar));
        return bn254.G2.Point.ZERO;
      },
      hardenSideChannel: true,
    }).groth;
    await hardenedGroth.createProof(setup.pkey, zeroWitness, prg('groth16-hardened-proof'));
    deepStrictEqual(hardenedInputs[0], zeroWitness);

    const randomBytesProof1 = prg('groth16-proof');

    let start = Date.now();
    const proof = await groth16.createProof(setup.pkey, witness, randomBytesProof1);
    // console.log(`\nProof generation, no workers: ${Date.now() - start}ms`);
    start = Date.now();
    deepStrictEqual(groth16.verifyProof(setup.vkey, proof), true);
    // console.log(`Proof verification, no workers: ${Date.now() - start}ms`);

    const groth16msm = zkp.buildSnark(bn254, {
      G1msm: methods.bn254_msmG1,
      G2msm: methods.bn254_msmG2,
    }).groth;
    const randomBytesProof2 = prg('groth16-proof');

    start = Date.now();
    const proof2 = await groth16msm.createProof(setup.pkey, witness, randomBytesProof2);
    // console.log(`Proof generation, with workers: ${Date.now() - start}ms`);
    start = Date.now();
    deepStrictEqual(groth16.verifyProof(setup.vkey, proof), true);
    // console.log(`Proof verification, with workers: ${Date.now() - start}ms`);
    deepStrictEqual(proof, proof2);

    const prepWorkerPkey = groth16msm.prepareProvingKey(setup.pkey);
    const prepWorkerVkey = groth16msm.prepareVerificationKey(setup.vkey);
    const proof3 = await groth16msm.createProof(prepWorkerPkey, witness, prg('groth16-proof'));
    deepStrictEqual(proof3, proof);
    deepStrictEqual(groth16msm.verifyProof(prepWorkerVkey, proof3), true);
    // console.log();
    terminate();
  });

  it('msmFast matches pippenger across edge cases and large batches', () => {
    const G1 = bn254.G1.Point;
    const G2 = bn254.G2.Point;
    const Fr = bn254.fields.Fr;
    const rnd = prg('msmFast-test');
    const randScalar = () => {
      let s = 0n;
      for (const b of rnd(32)) s = (s << 8n) | BigInt(b);
      return s % Fr.ORDER;
    };

    // Empty, zero points, zero scalars, 1n and -1n fast paths
    deepStrictEqual(msm.msmFast(G1, [], []).is0(), true);
    deepStrictEqual(msm.msmFast(G1, [G1.BASE, G1.ZERO], [0n, 5n]).is0(), true);
    deepStrictEqual(msm.msmFast(G1, [G1.BASE, G1.BASE], [1n, Fr.ORDER - 1n]).is0(), true);
    deepStrictEqual(
      msm.msmFast(G1, [G1.BASE, G1.BASE.double()], [1n, Fr.ORDER - 1n]).equals(G1.BASE.negate()),
      true
    );

    // Large batch (> 64 points) with boundary + random 254-bit scalars on G1
    const boundary = [
      0n,
      1n,
      2n,
      3n,
      31n,
      32n,
      33n,
      63n,
      64n,
      65n,
      (1n << 6n) - 1n,
      (1n << 12n) - 1n,
      1n << 253n,
      Fr.ORDER - 1n,
      Fr.ORDER - 2n,
    ];
    const pts1 = [];
    const scs1 = [];
    let cur1 = G1.BASE;
    for (let i = 0; i < 140; i++) {
      pts1.push(i % 19 === 0 ? G1.ZERO : cur1);
      cur1 = cur1.add(G1.BASE);
      scs1.push(i < boundary.length ? boundary[i] : randScalar());
    }
    deepStrictEqual(msm.msmFast(G1, pts1, scs1).equals(pippenger(G1, pts1, scs1)), true);

    // Large batch (> 64 points) with small scalars (maxBits < 12)
    const smallScs = pts1.map((_, i) => BigInt((i * 37) % 1024));
    deepStrictEqual(msm.msmFast(G1, pts1, smallScs).equals(pippenger(G1, pts1, smallScs)), true);

    // G2 batch (> 64 points)
    const pts2 = [];
    const scs2 = [];
    let cur2 = G2.BASE;
    for (let i = 0; i < 72; i++) {
      pts2.push(i % 13 === 0 ? G2.ZERO : cur2);
      cur2 = cur2.add(G2.BASE);
      scs2.push(i < boundary.length ? boundary[i] : randScalar());
    }
    deepStrictEqual(msm.msmFast(G2, pts2, scs2).equals(pippenger(G2, pts2, scs2)), true);

    // Validation errors
    throws(() => msm.msmFast(G1, [G1.BASE], [1n, 2n]), /equal length/);
    throws(() => msm.msmFast(G1, [G1.BASE], [Fr.ORDER]), /invalid scalar/);
    throws(() => msm.msmFast(G1, [null], [0n]), /invalid point/);
  });
});

it.runWhen(import.meta.url);
