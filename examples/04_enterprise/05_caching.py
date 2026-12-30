#!/usr/bin/env python3
"""
05_caching.py - Verification Caching

Cache public keys and verification results for performance.

Run: python 05_caching.py
"""

import vouch
from vouch.tools.cache import MemoryCache
import asyncio
import time

print("💾 Verification Caching")
print("=" * 50)


async def main():
    # =============================================================================
    # Setup Cache
    # =============================================================================

    print("\n📦 Setting up cache...")

    # Create memory cache (max 1000 entries, 5 minute TTL)
    cache = MemoryCache(max_size=1000, default_ttl=300)

    # Create an agent
    # A did:key identity in memory (nothing is hosted).
    agent = vouch.AgentIdentity(persist=False)

    print(f"Agent DID: {agent.did}")
    print("Cache config: max_size=1000, default_ttl=300s")

    # =============================================================================
    # Cache Public Keys
    # =============================================================================

    print("\n🔑 Caching public keys:")

    # Store the agent's two public keys in the cache: Ed25519, and ML-DSA for
    # the post-quantum proof (a did:key names only the Ed25519 one).
    await cache.set(
        key=f"pubkey:{agent.did}",
        value={"ed25519": agent.public_key_jwk, "mldsa": agent.signer.public_key_mldsa_multikey()},
        ttl=3600,  # 1 hour
    )
    print(f"   ✅ Cached public keys for {agent.did}")

    # Retrieve from cache
    cached_keys = await cache.get(f"pubkey:{agent.did}")
    if cached_keys:
        print(f"   📤 Retrieved from cache: {cached_keys['ed25519'][:40]}...")

    # =============================================================================
    # Verify with Cached Keys
    # =============================================================================

    print("\n🔍 Verification with cache:")

    async def verify_with_cache(credential: dict, did: str, cache: MemoryCache):
        """Verify a credential using a cached public key."""

        # Try to get the public keys from cache
        cache_key = f"pubkey:{did}"
        keys = await cache.get(cache_key)

        if keys:
            print(f"   Cache HIT for {did}")
        else:
            print(f"   Cache MISS for {did} - would fetch from DID document")
            # In real implementation, resolve DID and cache the key
            return {"valid": False, "error": "Key not in cache"}

        # Verify with the cached keys
        is_valid, passport = vouch.verify(
            credential, public_key=keys["ed25519"], mldsa_public_key=keys["mldsa"]
        )

        return {"valid": is_valid, "passport": passport}

    # Sign and verify with cache
    credential = agent.sign(action="test", target="demo", resource="https://example.org/demo")
    result = await verify_with_cache(credential, agent.did, cache)
    print(f"   Result: valid={result.get('valid')}")

    # =============================================================================
    # Cache Statistics
    # =============================================================================

    print("\n📊 Cache statistics:")

    stats = cache.stats
    print(f"   Entries: {stats.get('size', 0)}")
    print(f"   Hits: {stats.get('hits', 0)}")
    print(f"   Misses: {stats.get('misses', 0)}")
    print(f"   Hit ratio: {cache.hit_ratio:.1%}")

    # =============================================================================
    # Cache Operations
    # =============================================================================

    print("\n🔧 Cache operations:")

    # Check existence
    exists = await cache.exists(f"pubkey:{agent.did}")
    print(f"   Key exists: {exists}")

    # Delete
    deleted = await cache.delete(f"pubkey:{agent.did}")
    print(f"   Key deleted: {deleted}")

    # Clear all
    await cache.clear()
    print("   Cache cleared")

    stats = cache.stats
    print(f"   Entries after clear: {stats.get('size', 0)}")

    print("""
CACHING BENEFITS:

Performance:
   - Avoid repeated DID resolution
   - Sub-millisecond key lookups
   - Reduce external API calls

Cache Options:
   - MemoryCache - Single instance, LRU eviction
   - RedisCache - Distributed across instances
   - TieredCache - L1 memory + L2 Redis

Best Practices:
   - Cache public keys (they don't change often)
   - Use appropriate TTL (e.g., 1 hour)
   - Invalidate on key rotation
""")


if __name__ == "__main__":
    asyncio.run(main())
