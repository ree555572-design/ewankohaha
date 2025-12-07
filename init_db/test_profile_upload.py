#!/usr/bin/env python
# -*- coding: utf-8 -*-
"""
Test script for profile picture upload functionality
"""
import sys
import os
import sqlite3
from io import BytesIO

# Set encoding for console output
import io
sys.stdout = io.TextIOWrapper(sys.stdout.buffer, encoding='utf-8')

# Add src to path
sys.path.insert(0, 'src')

from app import app, get_db_connection, PROFILE_PICS_DIR

def test_profile_upload():
    """Test profile picture upload"""
    print("=" * 60)
    print("Profile Picture Upload Test")
    print("=" * 60)
    
    # Create a test client
    client = app.test_client()
    
    # First, login with existing test account
    print("\n1. Testing login...")
    response = client.post('/login', data={
        'username': 'test1_fortran',
        'password': 'Fortran@1234'
    }, follow_redirects=True)
    
    if response.status_code == 200:
        print("   ✓ Login successful with test1_fortran")
    else:
        print(f"   ✗ Login failed: {response.status_code}")
        return False
    
    # Test profile-settings page GET
    print("\n2. Testing profile settings page...")
    response = client.get('/profile-settings', follow_redirects=True)
    if response.status_code == 200:
        print("   ✓ Profile settings page loaded")
    else:
        print(f"   ✗ Profile settings page failed: {response.status_code}")
        return False
    
    # Create a fake image file
    print("\n3. Creating test image...")
    # Create a simple 1x1 pixel PNG
    png_data = bytes([
        0x89, 0x50, 0x4E, 0x47, 0x0D, 0x0A, 0x1A, 0x0A,
        0x00, 0x00, 0x00, 0x0D, 0x49, 0x48, 0x44, 0x52,
        0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x01,
        0x08, 0x02, 0x00, 0x00, 0x00, 0x90, 0x77, 0x53,
        0xDE, 0x00, 0x00, 0x00, 0x0C, 0x49, 0x44, 0x41,
        0x54, 0x08, 0x99, 0x63, 0xF8, 0x0F, 0x00, 0x00,
        0x01, 0x01, 0x01, 0x00, 0x1B, 0xB6, 0xEE, 0x56,
        0x00, 0x00, 0x00, 0x00, 0x49, 0x45, 0x4E, 0x44,
        0xAE, 0x42, 0x60, 0x82
    ])
    print("   ✓ Test image created (1x1 pixel PNG)")
    
    # Test profile picture upload
    print("\n4. Testing profile picture upload...")
    
    # Create form data with file
    data = {
        'fullname': 'Test User One',
        'email': 'test1@example.com',
        'profile_pic': (BytesIO(png_data), 'test.png')
    }
    
    response = client.post('/profile-settings', data=data, follow_redirects=True)
    
    print(f"   Response status: {response.status_code}")
    
    # Check response content for errors
    if b'error' in response.data.lower() or b'failed' in response.data.lower():
        print("   ✗ Error in response:")
        # Print relevant parts of response
        lines = response.data.decode('utf-8', errors='ignore').split('\n')
        for line in lines:
            if 'flash' in line.lower() or 'error' in line.lower():
                print(f"      {line[:100]}")
    
    if response.status_code == 200:
        print("   ✓ Profile upload request successful")
        
        # Check if file was saved
        expected_file = os.path.join(PROFILE_PICS_DIR, 'profile_12.png')
        if os.path.exists(expected_file):
            print(f"   ✓ Profile picture file saved: {expected_file}")
        else:
            print(f"   ✗ Profile picture file NOT found: {expected_file}")
            # List what's in the directory
            print(f"   Contents of {PROFILE_PICS_DIR}:")
            if os.path.exists(PROFILE_PICS_DIR):
                for f in os.listdir(PROFILE_PICS_DIR):
                    print(f"      - {f}")
            return False
    else:
        print(f"   ✗ Profile upload failed: {response.status_code}")
        return False
    
    # Verify database update
    print("\n5. Verifying database update...")
    db = get_db_connection()
    cursor = db.cursor()
    cursor.execute("SELECT profile_pic FROM users WHERE username = 'test1_fortran'")
    user = cursor.fetchone()
    db.close()
    
    if user and user[0]:
        print(f"   ✓ Database updated with profile_pic: {user[0]}")
    else:
        print("   ✗ Database NOT updated with profile_pic")
        return False
    
    # Check expected file location
    expected_file = os.path.join(PROFILE_PICS_DIR, 'profile_12.png')  # test1_fortran has ID 12
    
    # Check expected file location
    expected_file = os.path.join(PROFILE_PICS_DIR, 'profile_12.png')  # test1_fortran has ID 12
    
    print("\n" + "=" * 60)
    print("✓ All tests passed!")
    print("=" * 60)
    return True

if __name__ == "__main__":
    success = test_profile_upload()
    sys.exit(0 if success else 1)
