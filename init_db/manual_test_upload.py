#!/usr/bin/env python
# -*- coding: utf-8 -*-
"""
Manual test of profile picture upload
"""
import sys
import os
from io import BytesIO

sys.path.insert(0, 'src')

from app import app, get_db_connection, PROFILE_PICS_DIR

# Create app context
with app.app_context():
    # Create a test client that persists sessions
    with app.test_client() as client:
        print("=" * 60)
        print("Profile Picture Upload Test")
        print("=" * 60)
        
        # Login
        print("\n1. Logging in...")
        response = client.post('/login', data={
            'username': 'test1_fortran',
            'password': 'Fortran@1234'
        }, follow_redirects=True)
        print(f"   Status: {response.status_code}")
        
        # Get the profile page to verify it loads
        print("2. Getting profile settings page...")
        response = client.get('/profile-settings', follow_redirects=True)
        print(f"   Status: {response.status_code}")
        
        # Create a test PNG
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
        
        print("3. Uploading profile picture...")
        response = client.post('/profile-settings', data={
            'fullname': 'Test User',
            'email': 'test1_fortran@example.com',
            'profile_pic': (BytesIO(png_data), 'test.png')
        }, follow_redirects=True)
        
        print(f"   Status: {response.status_code}")
        
        # Check what was saved
        print("4. Checking files in profile_pics directory...")
        if os.path.exists(PROFILE_PICS_DIR):
            files = os.listdir(PROFILE_PICS_DIR)
            if files:
                for f in files:
                    full_path = os.path.join(PROFILE_PICS_DIR, f)
                    size = os.path.getsize(full_path)
                    print(f"   - {f} ({size} bytes)")
            else:
                print("   (empty directory)")
        else:
            print(f"   Directory doesn't exist: {PROFILE_PICS_DIR}")
        
        # Check database
        print("5. Checking database...")
        db = get_db_connection()
        cursor = db.cursor()
        cursor.execute("SELECT id, username, profile_pic FROM users WHERE username = ?", ('test1_fortran',))
        user = cursor.fetchone()
        db.close()
        
        if user:
            print(f"   ID: {user[0]}")
            print(f"   Username: {user[1]}")
            print(f"   Profile pic: {user[2]}")
        else:
            print("   User not found")
        
        print("\n" + "=" * 60)
