#!/usr/bin/env python
# -*- coding: utf-8 -*-
"""
Direct test of file upload to profile settings
"""
import sys
import os
from io import BytesIO

sys.path.insert(0, 'src')

from app import app, get_db_connection, PROFILE_PICS_DIR

print("Testing profile picture upload")
print("=" * 60)

# Create test PNG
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

with app.app_context():
    with app.test_client() as client:
        # Login first
        print("1. Logging in...")
        client.post('/login', data={
            'username': 'test1_fortran',
            'password': 'Fortran@1234'
        }, follow_redirects=True)
        
        # Now try to POST with file using different method
        print("2. Posting file with form data...")
        
        # Prepare form data using the FileStorage approach
        from werkzeug.datastructures import FileStorage
        file = FileStorage(
            stream=BytesIO(png_data),
            filename='test.png',
            content_type='image/png'
        )
        
        response = client.post('/profile-settings', 
            data={
                'fullname': 'Test User',
                'email': 'test1_fortran@example.com',
                'profile_pic': file
            },
            content_type='multipart/form-data',
            follow_redirects=True
        )
        
        print(f"   Response status: {response.status_code}")
        
        # Check if file was saved
        print("3. Checking profile_pics directory...")
        if os.path.exists(PROFILE_PICS_DIR):
            files = os.listdir(PROFILE_PICS_DIR)
            if files:
                for f in files:
                    path = os.path.join(PROFILE_PICS_DIR, f)
                    size = os.path.getsize(path)
                    print(f"   Found: {f} ({size} bytes)")
            else:
                print("   Directory is empty")
        
        # Check database
        print("4. Checking database...")
        db = get_db_connection()
        cursor = db.cursor()
        cursor.execute("SELECT profile_pic FROM users WHERE username = 'test1_fortran'")
        user = cursor.fetchone()
        db.close()
        
        if user and user[0]:
            print(f"   profile_pic in DB: {user[0]}")
        else:
            print("   profile_pic in DB: NULL")

print("=" * 60)
