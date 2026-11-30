// MIT License
// 
// Copyright (c) 2026 Peter Dennis Bartok 
// 
// Permission is hereby granted, free of charge, to any person obtaining a copy
// of this software and associated documentation files (the "Software"), to deal
// in the Software without restriction, including without limitation the rights
// to use, copy, modify, merge, publish, distribute, sublicense, and/or sell
// copies of the Software, and to permit persons to whom the Software is
// furnished to do so, subject to the following conditions:
// 
// The above copyright notice and this permission notice shall be included in all
// copies or substantial portions of the Software.
// 
// THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR
// IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY,
// FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT SHALL THE
// AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER
// LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING FROM,
// OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN THE
// SOFTWARE.
//

using System.Security.Cryptography;

namespace PQnet.test {

	[TestClass]
	public sealed class InputCheckTests {
		private const int Q = 3329;

		[TestMethod]
		[DataRow("ML-KEM-512", DisplayName = "ML-KEM-512")]
		[DataRow("ML-KEM-768", DisplayName = "ML-KEM-768")]
		[DataRow("ML-KEM-1024", DisplayName = "ML-KEM-1024")]
		public void TestDecapsulateRefusesLongCiphertext(string algorithm) {
			MlKemBase mlkem;
			byte[] public_key;
			byte[] private_key;
			byte[] ciphertext;
			byte[] long_ciphertext;
			byte[] shared_secret_key;
			string error;

			mlkem = GetMlKem(algorithm);
			mlkem.GenerateKeyPair(out public_key, out private_key);
			mlkem.Encapsulate(public_key, out _, out ciphertext);

			long_ciphertext = new byte[ciphertext.Length + 1];
			Array.Copy(ciphertext, long_ciphertext, ciphertext.Length);

			Assert.IsFalse(mlkem.Decapsulate(private_key, long_ciphertext, out shared_secret_key, out error), "A ciphertext with one byte appended was accepted");
			Assert.IsNull(shared_secret_key);
			Assert.IsNotNull(error);
			Assert.ThrowsException<CryptographicException>(() => mlkem.Decapsulate(private_key, long_ciphertext, out _));
		}

		[TestMethod]
		[DataRow("ML-KEM-512", DisplayName = "ML-KEM-512")]
		[DataRow("ML-KEM-768", DisplayName = "ML-KEM-768")]
		[DataRow("ML-KEM-1024", DisplayName = "ML-KEM-1024")]
		public void TestDecapsulateRefusesShortCiphertext(string algorithm) {
			MlKemBase mlkem;
			byte[] public_key;
			byte[] private_key;
			byte[] ciphertext;
			byte[] short_ciphertext;
			byte[] shared_secret_key;
			string error;

			mlkem = GetMlKem(algorithm);
			mlkem.GenerateKeyPair(out public_key, out private_key);
			mlkem.Encapsulate(public_key, out _, out ciphertext);

			short_ciphertext = new byte[ciphertext.Length - 1];
			Array.Copy(ciphertext, short_ciphertext, short_ciphertext.Length);

			Assert.IsFalse(mlkem.Decapsulate(private_key, short_ciphertext, out shared_secret_key, out error), "A ciphertext with its last byte removed was accepted");
			Assert.IsNull(shared_secret_key);
			Assert.IsNotNull(error);
			Assert.ThrowsException<CryptographicException>(() => mlkem.Decapsulate(private_key, short_ciphertext, out _));
		}

		[TestMethod]
		[DataRow("ML-KEM-512", DisplayName = "ML-KEM-512")]
		[DataRow("ML-KEM-768", DisplayName = "ML-KEM-768")]
		[DataRow("ML-KEM-1024", DisplayName = "ML-KEM-1024")]
		public void TestEncapsulateRefusesCoefficientNotBelowModulus(string algorithm) {
			MlKemBase mlkem;
			byte[] public_key;
			byte[] bad_key;
			byte[] shared_secret_key;
			byte[] ciphertext;
			string error;
			int[] values;
			int[] fields;

			mlkem = GetMlKem(algorithm);
			mlkem.GenerateKeyPair(out public_key, out _);

			// The first and the last value that are not below the modulus, in the first, an odd and the last 12-bit field
			values = new int[] { Q, 4095 };
			fields = new int[] { 0, 257, ((mlkem.PublicKeyBytes - 32) / 3 * 2) - 1 };
			for (int i = 0; i < values.Length; i++) {
				for (int j = 0; j < fields.Length; j++) {
					bad_key = (byte[])public_key.Clone();
					SetField(bad_key, fields[j], values[i]);

					Assert.IsFalse(mlkem.Encapsulate(bad_key, out shared_secret_key, out ciphertext, out error), $"A key with field {fields[j]} set to {values[i]} was accepted");
					Assert.IsNull(shared_secret_key);
					Assert.IsNull(ciphertext);
					Assert.IsNotNull(error);
					Assert.ThrowsException<CryptographicException>(() => mlkem.Encapsulate(bad_key, out _, out _));
					Assert.IsFalse(mlkem.CheckEncapsulationKey(bad_key, out error));
					Assert.IsNotNull(error);
				}
			}

			// The largest value below the modulus is a valid coefficient
			for (int j = 0; j < fields.Length; j++) {
				bad_key = (byte[])public_key.Clone();
				SetField(bad_key, fields[j], Q - 1);

				Assert.IsTrue(mlkem.CheckEncapsulationKey(bad_key, out error), error);
				Assert.IsNull(error);
				Assert.IsTrue(mlkem.Encapsulate(bad_key, out _, out _, out error), error);
			}
		}

		[TestMethod]
		[DataRow("ML-KEM-512", DisplayName = "ML-KEM-512")]
		[DataRow("ML-KEM-768", DisplayName = "ML-KEM-768")]
		[DataRow("ML-KEM-1024", DisplayName = "ML-KEM-1024")]
		public void TestDecapsulateRefusesKeyWithWrongHash(string algorithm) {
			MlKemBase mlkem;
			byte[] public_key;
			byte[] private_key;
			byte[] bad_key;
			byte[] ciphertext;
			byte[] shared_secret_key;
			string error;
			int[] offsets;

			mlkem = GetMlKem(algorithm);
			mlkem.GenerateKeyPair(out public_key, out private_key);
			mlkem.Encapsulate(public_key, out _, out ciphertext);

			// A byte of the hash, and a byte of the encapsulation key the hash is taken over
			offsets = new int[] { private_key.Length - 64, private_key.Length - 33, private_key.Length - 65 };
			for (int i = 0; i < offsets.Length; i++) {
				bad_key = (byte[])private_key.Clone();
				bad_key[offsets[i]] ^= 1;

				Assert.IsFalse(mlkem.Decapsulate(bad_key, ciphertext, out shared_secret_key, out error), $"A key with byte {offsets[i]} changed was accepted");
				Assert.IsNull(shared_secret_key);
				Assert.IsNotNull(error);
				Assert.ThrowsException<CryptographicException>(() => mlkem.Decapsulate(bad_key, ciphertext, out _));
				Assert.IsFalse(mlkem.CheckDecapsulationKey(bad_key, out error));
				Assert.IsNotNull(error);
			}
		}

		[TestMethod]
		[DataRow("ML-KEM-512", DisplayName = "ML-KEM-512")]
		[DataRow("ML-KEM-768", DisplayName = "ML-KEM-768")]
		[DataRow("ML-KEM-1024", DisplayName = "ML-KEM-1024")]
		public void TestKeyChecksAcceptGeneratedKeysAndRefuseWrongLengths(string algorithm) {
			MlKemBase mlkem;
			byte[] public_key;
			byte[] private_key;
			string error;

			mlkem = GetMlKem(algorithm);
			mlkem.GenerateKeyPair(out public_key, out private_key);

			Assert.IsTrue(mlkem.CheckEncapsulationKey(public_key, out error), error);
			Assert.IsNull(error);
			Assert.IsTrue(mlkem.CheckDecapsulationKey(private_key, out error), error);
			Assert.IsNull(error);

			Assert.IsFalse(mlkem.CheckEncapsulationKey(new byte[public_key.Length - 1], out error));
			Assert.IsNotNull(error);
			Assert.IsFalse(mlkem.CheckEncapsulationKey(new byte[public_key.Length + 1], out error));
			Assert.IsNotNull(error);
			Assert.IsFalse(mlkem.CheckEncapsulationKey(null, out error));
			Assert.IsNotNull(error);

			Assert.IsFalse(mlkem.CheckDecapsulationKey(new byte[private_key.Length - 1], out error));
			Assert.IsNotNull(error);
			Assert.IsFalse(mlkem.CheckDecapsulationKey(new byte[private_key.Length + 1], out error));
			Assert.IsNotNull(error);
			Assert.IsFalse(mlkem.CheckDecapsulationKey(null, out error));
			Assert.IsNotNull(error);
		}

		[TestMethod]
		public void TestSlhDsaGenerateKeyPairWithNullSeed() {
			SlhDsaBase slhdsa;
			byte[] public_key;
			byte[] private_key;
			byte[] other_private_key;
			string error;

			slhdsa = new SlhDsaShake_128f();

			Assert.IsTrue(slhdsa.GenerateKeyPair(out public_key, out private_key, null, out error), error);
			Assert.IsNull(error);
			Assert.AreEqual(slhdsa.PublicKeyBytes, public_key.Length);
			Assert.AreEqual(slhdsa.PrivateKeyBytes, private_key.Length);

			Assert.IsTrue(slhdsa.GenerateKeyPair(out _, out other_private_key, null, out error), error);
			CollectionAssert.AreNotEqual(private_key, other_private_key, "Two key pairs generated without a seed are the same");
		}

		[TestMethod]
		public void TestSlhDsaGenerateKeyPairSeedLengthMessage() {
			SlhDsaBase slhdsa;
			string error;

			slhdsa = new SlhDsaShake_128f();

			Assert.IsFalse(slhdsa.GenerateKeyPair(out _, out _, new byte[16], out error));
			StringAssert.Contains(error, "48");
		}

		[TestMethod]
		public void TestSlhDsaSignWithoutAdditionalRandomness() {
			SlhDsaBase slhdsa;
			byte[] public_key;
			byte[] private_key;
			byte[] message;
			byte[] signature;
			byte[] deterministic_signature;

			message = new byte[] { 1, 2, 3 };
			slhdsa = new SlhDsaShake_128f(false);
			slhdsa.GenerateKeyPair(out public_key, out private_key);

			// FIPS 205 algorithm 19: without additional randomness, opt_rand is PK.seed, the deterministic variant
			signature = slhdsa.slh_sign(message, null, private_key, null);
			Assert.IsTrue(slhdsa.slh_verify(message, signature, null, public_key));

			deterministic_signature = new SlhDsaShake_128f(true).slh_sign(message, null, private_key, null);
			CollectionAssert.AreEqual(deterministic_signature, signature);
		}

		[TestMethod]
		public void TestMlDsaHashSignWithoutAdditionalRandomness() {
			MlDsaBase mldsa;
			byte[] public_key;
			byte[] private_key;
			byte[] message;
			byte[] signature;
			byte[] zero_rnd_signature;

			message = new byte[] { 1, 2, 3 };
			mldsa = new MlDsa44(false);
			mldsa.GenerateKeyPair(out public_key, out private_key);

			// FIPS 204 algorithm 4: without additional randomness, rnd is 32 zero bytes, the deterministic variant
			signature = mldsa.hash_ml_sign(private_key, message, null, PreHashFunction.SHA512, null);
			Assert.IsTrue(mldsa.hash_ml_verify(message, signature, null, PreHashFunction.SHA512, public_key));

			zero_rnd_signature = mldsa.hash_ml_sign(private_key, message, null, PreHashFunction.SHA512, new byte[32]);
			CollectionAssert.AreEqual(zero_rnd_signature, signature);
		}

		private static MlKemBase GetMlKem(string algorithm) {
			switch (algorithm) {
				case "ML-KEM-512":
					return new MlKem512();
				case "ML-KEM-768":
					return new MlKem768();
				case "ML-KEM-1024":
					return new MlKem1024();

				default:
					throw new NotImplementedException($"Algorithm {algorithm} not supported");
			}
		}

		// Sets one 12-bit field of the byte encoding of a polynomial vector (FIPS 203 algorithm 5, d = 12)
		private static void SetField(byte[] encoded, int field, int value) {
			int offset;

			offset = field / 2 * 3;
			if ((field % 2) == 0) {
				encoded[offset] = (byte)value;
				encoded[offset + 1] = (byte)((encoded[offset + 1] & 0xF0) | (value >> 8));
			} else {
				encoded[offset + 1] = (byte)((encoded[offset + 1] & 0x0F) | ((value & 0x0F) << 4));
				encoded[offset + 2] = (byte)(value >> 4);
			}
		}
	}
}
