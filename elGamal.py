import random
import hashlib
import math
import time
import base64
import heapq

from sympy import isprime
from Crypto.Cipher import AES
from Crypto.Util.Padding import pad, unpad
from Crypto.Random import get_random_bytes

from display import Display, PERF_VIEW

class AESEnc:
    def __init__(self, bits=8):
        """Initialize the ElGamal Algorithm with a given bit length for prime generation."""
        self.utils = Display()
    def encrypt(self, message: str, key: str) -> str:
        """
        Encrypt the message using AES with CBC mode and return the base64 encoded ciphertext.
        """
        key = key.ljust(32)[:32]
        iv = get_random_bytes(AES.block_size)
        cipher = AES.new(key.encode(), AES.MODE_CBC, iv)
        padded_message = pad(message.encode(), AES.block_size)
        encrypted_message = cipher.encrypt(padded_message)
        # self.utils.print_color('x')
        # self.utils.print_info_same_line(ENC_MSG.decode())
        # self.utils.reset_color()
        return base64.b64encode(iv + encrypted_message).decode('utf-8')

    def decrypt(self, encrypted_message_b64: str, key: str) -> str:
        """
        Decrypt the base64 encoded encrypted message using AES and return the plaintext message.
        """
        key = key.ljust(32)[:32]
        try:
            encrypted_message_with_iv = base64.b64decode(encrypted_message_b64)
            iv = encrypted_message_with_iv[:AES.block_size]
            encrypted_message = encrypted_message_with_iv[AES.block_size:]
            if len(iv) != AES.block_size or len(encrypted_message) % AES.block_size != 0:
                raise ValueError("Invalid IV or ciphertext length")
            cipher = AES.new(key.encode(), AES.MODE_CBC, iv)
            # self.utils.print_color('x')
            # self.utils.print_info_same_line(DEC_MSG.decode())
            # self.utils.reset_color()
            return unpad(cipher.decrypt(encrypted_message), AES.block_size).decode('utf-8')
        except Exception as e:
            return f"Error during decryption: {str(e)}"

class ElGamalAlgo:
    def __init__(self, bits=8):
        """Initialize the ElGamal Algorithm with a given bit length for prime generation."""
        self.bits = bits
        self.enable_perf = False
        self.utils = Display()
        self.enabled_performance = PERF_VIEW

    def generate_large_prime(self):
        """Generates a large prime number of the given bit length."""
        while True:
            candidate = random.getrandbits(self.bits) | (1 << self.bits - 1) | 1
            if isprime(candidate):
                return candidate

    def generate_primitive_root(self, prime):
        """Finds a primitive root for the given prime number."""
        for g in range(2, prime):
            if pow(g, (prime - 1) // 2, prime) != 1:
                return g
        return None
    
    
    def cal_perf_time(self, per_for, start_time) :
        if(self.enabled_performance) :
            self.utils.print_color('x')
            self.utils.print_info(f"Performane time for {per_for} : {round((float(time.perf_counter()) - start_time)*1000,3)} ms")
            self.utils.reset_color()
        
    def generate_primes(self):
        """Generates the Diffie-Hellman key pair."""
        start_time = float(time.perf_counter())
        p = self.generate_large_prime()
        g = self.generate_primitive_root(p)
        self.cal_perf_time(f"generating large primes", start_time)
        return p, g
    
    def generate_keys(self, p, g):
        """Generate public and private keys."""
        start_time = float(time.perf_counter())
        x = random.randint(1, p - 1)
        y = self.mod_exp(g, x, p)
        self.cal_perf_time(f"generating public private key-pairs", start_time)
        return x, y
    
    def powerMod(self, base, exp, mod):
        """Compute base^exp % mod."""
        res = 1
        while exp > 0:
            if exp % 2 == 1:
                res = (res * base) % mod
            base = (base * base) % mod
            exp //= 2
        return res

    def elgamal_encrypt(self, session_key, doctor_public_key, p, g):
        """Encrypt the session key using ElGamal encryption."""
        k = random.randint(1, p - 1)
        c1 = pow(g, k, p)
        expo_doctor_public_key = pow(doctor_public_key, k)
        c2 = (session_key * expo_doctor_public_key) % p
        
        # self.utils.print_color('x')
        # self.utils.print_info_same_line(ENC_MSG.decode())
        # self.utils.reset_color()
        return (c1, c2)
    
    def elgamal_decrypt(self, c1, c2, x, p):
        """Decrypt the ciphertext using ElGamal decryption."""
        inv_cx_mod_p = self.powerMod(c1, p - 1 - x, p)
        # self.utils.print_color('x')
        # self.utils.print_info_same_line(DEC_MSG.decode())
        # self.utils.reset_color()
        return (c2 * inv_cx_mod_p) % p
        
    def generate_sign_content(self, c1, c2, id):
        """Generate the string to be signed."""
        TSi = float(time.time())
        RNi = random.randint(1, 2**2)
        message = f"{TSi}+{RNi}+{id}+{c1}+{c2}"
        return TSi, RNi, id, message
    
    def split_signature_content(self, message, myid):
        """
        Split the signature content and verify the provided id.
        Returns timestamp, random number, message string, c1, c2, and verification flag.
        """
        Rni, id, c1, c2 = map(int, message.split("+")[1:])  # Convert Rni, id, c1, c2 to integers
        Tsi = float(message.split("+")[0])  # Convert the first value (Tsi) to a float
        message = f"{Tsi}+{Rni}+{id}+{c1}+{c2}"
        return Tsi, Rni, message, c1, c2, (id == myid)

    def mod_exp(self, base, exp, mod):
        """Efficient modular exponentiation."""
        return pow(base, exp, mod)

    def modular_inverse(self, a, p):
        """Compute the modular inverse of a modulo p."""
        for i in range(1, p):
            if (a * i) % p == 1:
                return i
        return None

    def hash_message(self, message):
        """Hash the message using SHA-256 and return an integer."""
        start_time = float(time.perf_counter())
        hashed = int(hashlib.sha256(message.encode()).hexdigest(), 16)
        self.cal_perf_time(f"Hashing message", start_time)
        return hashed

    def sign_message(self, p, g, x, m):
        """Sign the message using ElGamal signature scheme."""
        start_time = float(time.perf_counter())
        H_m = self.hash_message(m)
        while True:
            k = random.randint(2, p - 2)
            if math.gcd(k, p - 1) == 1:
                k_inv = self.modular_inverse(k, p - 1)
                if k_inv is not None:
                    break
        r = self.mod_exp(g, k, p)
        s = (k_inv * (H_m - x * r)) % (p - 1)
        
        
        self.cal_perf_time(f"signing message", start_time)
        return r, s

    def verify_signature(self, p, g, h, m, r, s):
        """Verify the ElGamal signature."""
        start_time = float(time.perf_counter())
        H_m = self.hash_message(m)
        if r <= 0 or r >= p or s <= 0 or s >= p - 1:
            return False
        v1 = (self.mod_exp(h, r, p) * self.mod_exp(r, s, p)) % p
        v2 = self.mod_exp(g, H_m, p)
        
        self.cal_perf_time(f"Verification of signature", start_time)
        return v1 == v2



class MinHeapMap:
    def __init__(self):
        self.heap = []  # Min-heap
        self.map = {}   # Regular dictionary to maintain key-value pairs

    def insert(self, key, value):
        # print("Inserting", key, value)
        if key in self.map:
            # If the key already exists, remove the old value and update
            self.remove(key)
        # Insert new value
        self.map[key] = value
        heapq.heappush(self.heap, (value, key))  # Push (value, key) tuple into the heap

    def remove(self, key):
        if key in self.map:
            value = self.map.pop(key)
            # Need to rebuild the heap after removal (heap doesn't support deletion directly)
            self.heap = [(v, k) for v, k in self.heap if k != key]
            heapq.heapify(self.heap)

    def get_min(self):
        if self.heap:
            # Return the minimum value (smallest value with its associated key)
            value, key = self.heap[0]
            return key, value
        return None, None

    def pop_min(self):
        if self.heap:
            # Pop and return the minimum value (smallest value with its associated key)
            value, key = heapq.heappop(self.heap)
            self.map.pop(key)  # Remove from map as well
            return (key, value)
        return None

    def get_all(self):
        return sorted(self.heap)  # Return all items sorted by value