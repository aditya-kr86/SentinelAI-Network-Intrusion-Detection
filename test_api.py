#!/usr/bin/env python3
"""
API Test Script for Network Intrusion Detection System
======================================================
Tests the API endpoints to ensure proper functioning.

Usage:
    python test_api.py
"""

import requests
import json
import time
from typing import Dict, Any

# API Base URL
BASE_URL = "http://localhost:8000"

# Test data samples
TEST_SAMPLES = {
    "normal": {
        "duration": 0, "protocol_type": "tcp", "service": "http", "flag": "SF",
        "src_bytes": 215, "dst_bytes": 45076, "land": 0, "wrong_fragment": 0,
        "urgent": 0, "hot": 0, "num_failed_logins": 0, "logged_in": 1,
        "num_compromised": 0, "root_shell": 0, "su_attempted": 0, "num_root": 0,
        "num_file_creations": 0, "num_shells": 0, "num_access_files": 0,
        "num_outbound_cmds": 0, "is_host_login": 0, "is_guest_login": 0,
        "count": 8, "srv_count": 8, "serror_rate": 0.0, "srv_serror_rate": 0.0,
        "rerror_rate": 0.0, "srv_rerror_rate": 0.0, "same_srv_rate": 1.0,
        "diff_srv_rate": 0.0, "srv_diff_host_rate": 0.0, "dst_host_count": 255,
        "dst_host_srv_count": 255, "dst_host_same_srv_rate": 1.0,
        "dst_host_diff_srv_rate": 0.0, "dst_host_same_src_port_rate": 0.0,
        "dst_host_srv_diff_host_rate": 0.0, "dst_host_serror_rate": 0.0,
        "dst_host_srv_serror_rate": 0.0, "dst_host_rerror_rate": 0.0,
        "dst_host_srv_rerror_rate": 0.0
    },
    "dos": {
        "duration": 0, "protocol_type": "tcp", "service": "private", "flag": "S0",
        "src_bytes": 0, "dst_bytes": 0, "land": 0, "wrong_fragment": 0,
        "urgent": 0, "hot": 0, "num_failed_logins": 0, "logged_in": 0,
        "num_compromised": 0, "root_shell": 0, "su_attempted": 0, "num_root": 0,
        "num_file_creations": 0, "num_shells": 0, "num_access_files": 0,
        "num_outbound_cmds": 0, "is_host_login": 0, "is_guest_login": 0,
        "count": 123, "srv_count": 6, "serror_rate": 1.0, "srv_serror_rate": 1.0,
        "rerror_rate": 0.0, "srv_rerror_rate": 0.0, "same_srv_rate": 0.05,
        "diff_srv_rate": 0.07, "srv_diff_host_rate": 0.0, "dst_host_count": 255,
        "dst_host_srv_count": 26, "dst_host_same_srv_rate": 0.1,
        "dst_host_diff_srv_rate": 0.05, "dst_host_same_src_port_rate": 0.0,
        "dst_host_srv_diff_host_rate": 0.0, "dst_host_serror_rate": 1.0,
        "dst_host_srv_serror_rate": 1.0, "dst_host_rerror_rate": 0.0,
        "dst_host_srv_rerror_rate": 0.0
    },
    "probe": {
        "duration": 0, "protocol_type": "icmp", "service": "eco_i", "flag": "SF",
        "src_bytes": 18, "dst_bytes": 0, "land": 0, "wrong_fragment": 0,
        "urgent": 0, "hot": 0, "num_failed_logins": 0, "logged_in": 0,
        "num_compromised": 0, "root_shell": 0, "su_attempted": 0, "num_root": 0,
        "num_file_creations": 0, "num_shells": 0, "num_access_files": 0,
        "num_outbound_cmds": 0, "is_host_login": 0, "is_guest_login": 0,
        "count": 1, "srv_count": 1, "serror_rate": 0.0, "srv_serror_rate": 0.0,
        "rerror_rate": 0.0, "srv_rerror_rate": 0.0, "same_srv_rate": 1.0,
        "diff_srv_rate": 0.0, "srv_diff_host_rate": 0.0, "dst_host_count": 1,
        "dst_host_srv_count": 16, "dst_host_same_srv_rate": 1.0,
        "dst_host_diff_srv_rate": 0.0, "dst_host_same_src_port_rate": 1.0,
        "dst_host_srv_diff_host_rate": 1.0, "dst_host_serror_rate": 0.0,
        "dst_host_srv_serror_rate": 0.0, "dst_host_rerror_rate": 0.0,
        "dst_host_srv_rerror_rate": 0.0
    },
    "r2l": {
        "duration": 15159, "protocol_type": "tcp", "service": "ftp", "flag": "SF",
        "src_bytes": 350, "dst_bytes": 1185, "land": 0, "wrong_fragment": 0,
        "urgent": 0, "hot": 6, "num_failed_logins": 0, "logged_in": 1,
        "num_compromised": 0, "root_shell": 0, "su_attempted": 0, "num_root": 0,
        "num_file_creations": 0, "num_shells": 0, "num_access_files": 0,
        "num_outbound_cmds": 0, "is_host_login": 0, "is_guest_login": 1,
        "count": 1, "srv_count": 2, "serror_rate": 0.0, "srv_serror_rate": 0.0,
        "rerror_rate": 0.0, "srv_rerror_rate": 0.0, "same_srv_rate": 1.0,
        "diff_srv_rate": 0.0, "srv_diff_host_rate": 1.0, "dst_host_count": 255,
        "dst_host_srv_count": 142, "dst_host_same_srv_rate": 0.56,
        "dst_host_diff_srv_rate": 0.02, "dst_host_same_src_port_rate": 0.0,
        "dst_host_srv_diff_host_rate": 0.0, "dst_host_serror_rate": 0.0,
        "dst_host_srv_serror_rate": 0.0, "dst_host_rerror_rate": 0.0,
        "dst_host_srv_rerror_rate": 0.0
    }
}


def print_section(title: str):
    """Print a formatted section header."""
    print(f"\n{'='*70}")
    print(f"  {title}")
    print(f"{'='*70}")


def test_health() -> bool:
    """Test the /health endpoint."""
    print_section("Testing /health endpoint")
    
    try:
        response = requests.get(f"{BASE_URL}/health", timeout=5)
        
        if response.status_code == 200:
            data = response.json()
            print(f"✅ Status: {response.status_code}")
            print(f"✅ Service Status: {data.get('status')}")
            print(f"✅ Model Loaded: {data.get('model_loaded')}")
            print(f"✅ API Version: {data.get('version')}")
            print(f"✅ Threshold: {data.get('threshold')}")
            print(f"✅ Uptime: {data.get('uptime_seconds', 0):.2f}s")
            return True
        else:
            print(f"❌ Failed with status code: {response.status_code}")
            return False
            
    except requests.exceptions.ConnectionError:
        print("❌ Connection Error: Could not connect to the API")
        print("   Make sure the server is running with: ./start.sh")
        return False
    except Exception as e:
        print(f"❌ Error: {e}")
        return False


def test_predict(sample_type: str, data: Dict[str, Any]) -> bool:
    """Test the /predict endpoint."""
    print_section(f"Testing /predict endpoint - {sample_type.upper()} Traffic")
    
    try:
        response = requests.post(
            f"{BASE_URL}/predict",
            json=data,
            headers={"Content-Type": "application/json"},
            timeout=10
        )
        
        if response.status_code == 200:
            result = response.json()
            
            # Validate response structure
            required_fields = [
                'prediction', 'is_attack', 'confidence', 
                'attack_probability', 'risk_level', 'inference_time_ms'
            ]
            
            missing_fields = [f for f in required_fields if f not in result]
            if missing_fields:
                print(f"❌ Missing fields: {missing_fields}")
                return False
            
            # Display results
            print(f"✅ Status: {response.status_code}")
            print(f"✅ Prediction: {result['prediction']}")
            print(f"✅ Is Attack: {result['is_attack']}")
            print(f"✅ Confidence: {result['confidence']:.4f}")
            print(f"✅ Attack Probability: {result['attack_probability']:.4f}")
            print(f"✅ Risk Level: {result['risk_level']}")
            print(f"✅ Inference Time: {result['inference_time_ms']:.2f}ms")
            
            # Check explanation
            if 'explanation' in result and result['explanation']:
                explanation = result['explanation']
                if 'top_factors' in explanation:
                    print(f"✅ Explanation: {len(explanation['top_factors'])} top factors")
                    print("\n   Top 3 Contributing Factors:")
                    for i, factor in enumerate(explanation['top_factors'][:3], 1):
                        print(f"   {i}. {factor['feature']}: "
                              f"{factor['shap_value']:+.4f} "
                              f"({factor['impact']})")
                else:
                    print(f"⚠️  Explanation missing top_factors")
            else:
                print(f"⚠️  No explanation provided")
            
            return True
        else:
            print(f"❌ Failed with status code: {response.status_code}")
            print(f"   Response: {response.text}")
            return False
            
    except Exception as e:
        print(f"❌ Error: {e}")
        return False


def test_static_files() -> bool:
    """Test if static files are being served."""
    print_section("Testing Static Files")
    
    try:
        # Test main page
        response = requests.get(f"{BASE_URL}/", timeout=5)
        if response.status_code == 200:
            print(f"✅ Main page (/) - Status: {response.status_code}")
        else:
            print(f"❌ Main page (/) - Status: {response.status_code}")
            return False
        
        # Test static CSS
        response = requests.get(f"{BASE_URL}/static/styles.css", timeout=5)
        if response.status_code == 200:
            print(f"✅ CSS file - Status: {response.status_code}")
        else:
            print(f"⚠️  CSS file - Status: {response.status_code}")
        
        # Test static JS
        response = requests.get(f"{BASE_URL}/static/app.js", timeout=5)
        if response.status_code == 200:
            print(f"✅ JS file - Status: {response.status_code}")
        else:
            print(f"⚠️  JS file - Status: {response.status_code}")
        
        return True
        
    except Exception as e:
        print(f"❌ Error: {e}")
        return False


def run_all_tests():
    """Run all tests."""
    print("\n" + "="*70)
    print("  🧪 Network Intrusion Detection System - API Test Suite")
    print("="*70)
    
    results = []
    
    # Test 1: Health check
    results.append(("Health Check", test_health()))
    
    time.sleep(0.5)
    
    # Test 2: Static files
    results.append(("Static Files", test_static_files()))
    
    time.sleep(0.5)
    
    # Test 3: Normal traffic prediction
    results.append(("Normal Traffic Prediction", 
                    test_predict("normal", TEST_SAMPLES["normal"])))
    
    time.sleep(0.5)
    
    # Test 4: DoS attack prediction
    results.append(("DoS Attack Prediction", 
                    test_predict("dos", TEST_SAMPLES["dos"])))
    
    time.sleep(0.5)
    
    # Test 5: Probe attack prediction
    results.append(("Probe Attack Prediction", 
                    test_predict("probe", TEST_SAMPLES["probe"])))
    
    time.sleep(0.5)
    
    # Test 6: R2L attack prediction
    results.append(("R2L Attack Prediction", 
                    test_predict("r2l", TEST_SAMPLES["r2l"])))
    
    # Summary
    print_section("Test Summary")
    passed = sum(1 for _, result in results if result)
    total = len(results)
    
    for test_name, result in results:
        status = "✅ PASS" if result else "❌ FAIL"
        print(f"{status} - {test_name}")
    
    print(f"\n{'='*70}")
    print(f"  Results: {passed}/{total} tests passed")
    print(f"{'='*70}\n")
    
    return passed == total


if __name__ == "__main__":
    import sys
    
    success = run_all_tests()
    sys.exit(0 if success else 1)
