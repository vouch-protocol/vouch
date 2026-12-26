#!/usr/bin/env python3
"""
Demo script showing how an AI agent uses Vouch Protocol with Hasura.

Prerequisites:
1. Run: docker-compose up  (starts Hasura + Vouch Protocol webhook)
2. Run: python demo_agent.py

This script simulates an AI agent making authenticated GraphQL requests.
"""

import os
import json
import requests

import vouch


def hasura_resource() -> str:
    """The GraphQL endpoint this credential is bound to."""
    return os.getenv("HASURA_URL", "http://localhost:8080/v1/graphql")


def main():
    # -------------------------------------------------------------------------
    # Step 1: Generate or load agent credentials
    # -------------------------------------------------------------------------
    print("🔑 Generating agent credentials...")

    # A did:key identity kept in memory: nothing to host. A hosted did:web
    # identity works the same way.
    agent = vouch.AgentIdentity(persist=False)

    print(f"   Agent DID: {agent.did}")
    print(f"   Public Key: {agent.public_key_jwk[:50]}...")

    # -------------------------------------------------------------------------
    # Step 2: Sign a GraphQL query with intent
    # -------------------------------------------------------------------------
    print("\n✍️  Signing GraphQL request with Vouch Protocol...")

    graphql_query = "{ users { id name email } }"
    intent = {
        "action": "hasura.request",  # the action the Hasura webhook guards
        "target": "hasura",  # the policy's target
        "resource": hasura_resource(),
        "query": graphql_query,
        "reason": "Fetching user list for daily report",
    }

    # The role comes from the webhook's RoleMapping, never from the agent.
    credential = agent.sign(intent)

    print(f"   Intent: {intent['action']}")
    print(f"   Credential id: {credential['id']}")

    # -------------------------------------------------------------------------
    # Step 3: Make authenticated request to Hasura
    # -------------------------------------------------------------------------
    print("\n📡 Making authenticated request to Hasura...")

    hasura_url = os.getenv("HASURA_URL", "http://localhost:8080/v1/graphql")

    headers = {
        "Content-Type": "application/json",
        "Vouch-Credential": json.dumps(credential, separators=(",", ":")),
    }

    payload = {"query": graphql_query}

    try:
        response = requests.post(hasura_url, headers=headers, json=payload, timeout=5)

        print(f"   Status: {response.status_code}")
        print(f"   Response: {response.text[:200]}...")

        if response.status_code == 200:
            print("\n✅ SUCCESS! Agent authenticated and query executed.")
        else:
            print("\n❌ Request failed (this is expected if Hasura isn't running)")
            print("   Run 'docker-compose up' first to start the demo environment.")

    except requests.exceptions.ConnectionError:
        print("\n⚠️  Could not connect to Hasura.")
        print("   Run 'docker-compose up' first to start the demo environment.")

    # -------------------------------------------------------------------------
    # Step 4: Show what the webhook would see
    # -------------------------------------------------------------------------
    print("\n📋 What the Vouch Protocol webhook verifies:")
    print(f"   • Agent DID (identity): {agent.did}")
    print(f"   • Intent: {intent['action']}")
    print("   • Role: from the operator's RoleMapping (agent_minimal by default)")
    print("   • Signature: Ed25519 (cryptographically verified)")


if __name__ == "__main__":
    main()
