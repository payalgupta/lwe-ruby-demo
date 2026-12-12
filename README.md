# Learning With Errors (LWE) demo in Ruby

A tiny, heavily commented Ruby script that shows the idea behind **post-quantum encryption**: hide a secret inside equations, add a little random noise, and watch an attack that works on clean data fail on noisy data.

LWE is the math behind **ML-KEM**, NIST's main post-quantum encryption standard (FIPS 203).

Read the blog post: _[https://payalgupta.hashnode.dev/security-concepts-explained-through-simulations-1-let-s-build-the-math-behind-post-quantum-encryption-in-ruby]_

## What it does

1. Creates a secret (4 numbers) and a public matrix (8 × 4 random numbers).
2. Multiplies them to get a clean result, then adds small noise (-2 to +2).
3. Saves what an attacker sees (`public.csv`) and what only we know (`private.csv`) to `lwe_output/`.
4. Plays the attacker: tries to solve for the secret with Gaussian elimination, on both the clean and the noisy results.
5. Prints a comparison table and a summary.

## Run it

```bash
ruby lwe_demo.rb
```

Uses only libraries that come with Ruby. On Ruby 3.1 and later, you may need to run `gem install matrix` first.

## Try this

Change `NOISE_RANGE = (-2..2).to_a` to `NOISE_RANGE = [0]` and run it again. Without noise, the secret is recovered every time.

## Important

This is a **learning demo, not real cryptography**. The sizes are tiny on purpose, so it is not secure. Real ML-KEM works with hundreds of numbers at once. Never use this code to protect real data.
