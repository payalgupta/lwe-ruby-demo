# =============================================================
# Learning With Errors (LWE): a tiny demo in Ruby
# Author: Payal Gupta, payalgupta.hashnode.dev
#
# LWE is the math behind ML-KEM, the main post-quantum
# standard. The idea: hide a secret inside equations,
# then add small random "noise" so the equations can't be
# solved backwards, even by a quantum computer.
#
# NOTE: these numbers are tiny so we can see what's happening.
# Real LWE uses hundreds of dimensions. A demo this small
# is NOT secure.
# =============================================================

require "matrix"
require "securerandom"
require "csv"
require "fileutils"

# -------------------------------------------------------------
# Step 1: choose the sizes
# -------------------------------------------------------------
# Q: the modulus. All math "wraps around" at Q, like a clock.
#    13 o'clock on a 12-hour clock is 1. Here, 98 becomes 1.
# N: how many numbers are in the secret.
# M: how many public equations we publish.
#    We publish more equations (8) than unknowns (4).
Q = 97
N = 4
M = 8

# -------------------------------------------------------------
# Step 2: create the secret and the public matrix
# -------------------------------------------------------------
# random_mod_q gives a random whole number from 0 to Q-1.
# SecureRandom is used because it's built for cryptography,
# unlike rand, which is predictable.
def random_mod_q
  SecureRandom.random_number(Q)
end

# The SECRET: the hidden key only we know.
secret = Vector.elements(Array.new(N) { random_mod_q })

# The PUBLIC MATRIX A: 8 rows x 4 columns of random numbers.
# Everyone can see this, including attackers.
a_matrix = Matrix.build(M, N) { random_mod_q }

puts "Secret s (hidden): #{secret.to_a.inspect}"
puts "Public matrix A (everyone can see):"
a_matrix.to_a.each { |row| puts "  #{row.inspect}" }

# -------------------------------------------------------------
# Step 3a: the CLEAN result (no noise)
# -------------------------------------------------------------
# Multiply the public matrix by the secret: b_clean = A x s.
# Each row of A gives one equation, for example:
#   row [12, 40, 7, 88] -> (12*s1 + 40*s2 + 7*s3 + 88*s4) % Q
# Then wrap every result with % Q to stay between 0 and Q-1.
#
# If we published A and b_clean, an attacker could solve
# these equations like school algebra and find the secret.
b_clean = (a_matrix * secret).map { |x| x % Q }

# -------------------------------------------------------------
# Step 3b: the NOISE (the key idea of LWE)
# -------------------------------------------------------------
# For each equation, pick a small random "error": -2, -1, 0, 1 or 2.
# It's tiny compared with Q, so we (who know the secret) can
# still work with the results, but it breaks exact algebra.
NOISE_RANGE = (-2..2).to_a

noise = Vector.elements(Array.new(M) { NOISE_RANGE.sample(random: SecureRandom) })

# -------------------------------------------------------------
# Step 3c: the NOISY result (what we actually publish)
# -------------------------------------------------------------
# b = (A x s + e) % Q
# Ruby's % always returns a positive number here,
# so -1 % 97 becomes 96. That's the "wrap around".
b_noisy = (b_clean + noise).map { |x| x % Q }

puts "\nClean result b_clean (never published): #{b_clean.to_a.inspect}"
puts "Noise e (secret, tiny):                 #{noise.to_a.inspect}"
puts "Noisy result b (published):             #{b_noisy.to_a.inspect}"

# -------------------------------------------------------------
# Step 4: export the data
# -------------------------------------------------------------
# We save two files, to make the difference clear:
#   public.csv  - what everyone sees (A and the noisy b)
#   private.csv - what only we know (secret, noise, clean b)
# In real life, private data is never written to plain files.
# We do it here only so we can study the demo.
OUTPUT_DIR = "lwe_output"
FileUtils.mkdir_p(OUTPUT_DIR)

# public.csv: one row per equation: A's 4 numbers, then b
CSV.open(File.join(OUTPUT_DIR, "public.csv"), "w") do |csv|
  csv << (1..N).map { |i| "a#{i}" } + ["b_noisy"]
  M.times do |row|
    csv << a_matrix.row(row).to_a + [b_noisy[row]]
  end
end

# private.csv: the secret, then each equation's clean value and noise
CSV.open(File.join(OUTPUT_DIR, "private.csv"), "w") do |csv|
  csv << ["secret"] + secret.to_a
  csv << []
  csv << ["equation", "b_clean", "noise", "b_noisy"]
  M.times do |row|
    csv << [row + 1, b_clean[row], noise[row], b_noisy[row]]
  end
end

puts "\nSaved #{OUTPUT_DIR}/public.csv and #{OUTPUT_DIR}/private.csv"

# -------------------------------------------------------------
# Step 5: play the attacker
# -------------------------------------------------------------
# solve_mod solves 4 equations with 4 unknowns, all "mod Q".
# It's normal algebra, with one twist: there's no plain
# division in mod-Q math, so we multiply by an "inverse".
# Because Q (97) is prime, the inverse of x is x^(Q-2) mod Q.
# Returns nil if these 4 equations can't be solved (rare).
def solve_mod(rows, values)
  n = rows.first.size
  # Build the "augmented" table: each row is [a1, a2, a3, a4, b]
  aug = rows.each_with_index.map { |r, i| r.map { |x| x % Q } + [values[i] % Q] }

  n.times do |col|
    # Find a row with a non-zero number in this column
    pivot = (col...n).find { |r| aug[r][col] != 0 }
    return nil unless pivot
    aug[col], aug[pivot] = aug[pivot], aug[col]

    # Scale that row so its leading number becomes 1
    inv = aug[col][col].pow(Q - 2, Q)
    aug[col] = aug[col].map { |x| (x * inv) % Q }

    # Cancel this unknown from every other row
    n.times do |r|
      next if r == col
      factor = aug[r][col]
      aug[r] = aug[r].each_with_index.map { |x, j| (x - factor * aug[col][j]) % Q }
    end
  end

  aug.map(&:last) # the last column now holds the answer
end

# The attacker picks any 4 of the 8 equations and solves them.
def attack(a_matrix, b)
  rows = a_matrix.to_a
  (0...M).to_a.combination(N) do |idx|
    guess = solve_mod(idx.map { |i| rows[i] }, idx.map { |i| b[i] })
    return guess if guess
  end
  nil
end

guess_clean = attack(a_matrix, b_clean)
guess_noisy = attack(a_matrix, b_noisy)

puts "\n--- Attacker results ---"
puts "Real secret:              #{secret.to_a.inspect}"
puts "Guess from CLEAN data:    #{guess_clean.inspect}"
puts "Guess from NOISY data:    #{guess_noisy.inspect}"

# -------------------------------------------------------------
# Step 6: compare clean vs noisy, and sum up
# -------------------------------------------------------------
# Simple terminal colours (ANSI codes), in place of Colorama.
GREEN = "\e[32m"
RED   = "\e[31m"
BOLD  = "\e[1m"
RESET = "\e[0m"

def color(text, code)
  "#{code}#{text}#{RESET}"
end

# Table: how the small noise changed each published number.
puts "\n#{BOLD}--- How noise changed each equation ---#{RESET}"
puts "Eq | Clean b | Noise | Published b"
puts "---+---------+-------+------------"
M.times do |i|
  noise_text = noise[i].zero? ? " 0" : format("%+d", noise[i])
  puts format("%2d | %7d | %5s | %11d", i + 1, b_clean[i], noise_text, b_noisy[i])
end

# Check a guess: how many of the 8 equations does it explain?
# The real secret explains all of them. A wrong guess only
# explains the 4 equations it was built from.
def check_guess(a_matrix, guess, b)
  predicted = (a_matrix * Vector.elements(guess)).map { |x| x % Q }
  (0...M).count { |i| predicted[i] == b[i] }
end

clean_hits = check_guess(a_matrix, guess_clean, b_clean)
noisy_hits = check_guess(a_matrix, guess_noisy, b_noisy)

puts "\n#{BOLD}--- Summary ---#{RESET}"
if guess_clean == secret.to_a
  puts "Without noise: #{color("secret RECOVERED", RED)} (guess fits #{clean_hits}/#{M} equations)"
end
if guess_noisy == secret.to_a
  puts "With noise: lucky guess (rare in a tiny demo, impossible at real sizes)"
else
  puts "With noise:    #{color("secret PROTECTED", GREEN)} (guess fits only #{noisy_hits}/#{M} equations)"
end
puts "\nA noise of just -2 to +2 was enough to break the attack."