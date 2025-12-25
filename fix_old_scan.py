#!/usr/bin/env python3
from firebase_db import FirebaseDatabase

db = FirebaseDatabase()
scans = db.get_scan_history(limit=1000)

print(f"Fixing {len(scans)} scans...")
for scan in scans:
    confidence = scan.get('confidence', 0)
    
    # Add missing fields
    db.db.collection('scans').document(scan['scan_id']).update({
        'suspicious_probability': confidence,
        'benign_probability': 100 - confidence
    })
    print(f"✅ Fixed: {scan['filename']}")

print("Done!")