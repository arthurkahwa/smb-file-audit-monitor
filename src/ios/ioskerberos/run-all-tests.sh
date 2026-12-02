#!/bin/bash

# Run all Kerberos UI tests
echo "Running all Kerberos UI tests..."

echo "1. Running success scenarios..."
maestro test .maestro/login-success.yaml || echo "Success test failed"

echo "2. Running failure scenarios..."
maestro test .maestro/login-failure.yaml || echo "Failure test failed"

echo "3. Running validation tests..."
maestro test .maestro/validation.yaml || echo "Validation test failed"

echo "4. Running edge case tests..."
maestro test .maestro/edge-cases.yaml || echo "Edge case test failed"

echo "All tests completed!"