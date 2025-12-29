#!/usr/bin/env python3
"""
MalScan AI - Firebase Database Manager
Handles scan history, user authentication, and database maintenance.
"""

import firebase_admin
from firebase_admin import credentials, firestore, auth
from datetime import datetime
import hashlib
import json
import sys

class FirebaseDatabase:
    def __init__(self, credentials_path='firebase-credentials.json'):
        """Initialize Firebase connection"""
        try:
            # Initialize Firebase Admin SDK
            if not firebase_admin._apps:
                cred = credentials.Certificate(credentials_path)
                firebase_admin.initialize_app(cred)
            
            # Get Firestore client
            self.db = firestore.client()
            print("✅ Firebase initialized successfully")
            
        except Exception as e:
            print(f"❌ Firebase initialization error: {e}")
            print("Make sure 'firebase-credentials.json' exists in your project folder")
            raise
    
    # ==================== USER MANAGEMENT ====================
    
    def register_user(self, username, email, password):
        """Register a new user with Firebase Auth and Firestore"""
        try:
            # Create user in Firebase Authentication
            user = auth.create_user(
                email=email,
                password=password,
                display_name=username
            )
            
            # Store additional user data in Firestore
            user_data = {
                'username': username,
                'email': email,
                'created_at': firestore.SERVER_TIMESTAMP,
                'last_login': None,
                'uid': user.uid
            }
            
            self.db.collection('users').document(user.uid).set(user_data)
            
            return {
                'success': True,
                'user_id': user.uid,
                'username': username
            }
            
        except auth.EmailAlreadyExistsError:
            return {'success': False, 'error': 'Email already exists'}
        except Exception as e:
            return {'success': False, 'error': str(e)}
    
    def login_user(self, email, password):
        """
        Verify user login (Note: Firebase Admin SDK doesn't verify passwords directly)
        For production, use Firebase Client SDK on frontend or custom token
        """
        try:
            # Get user by email
            user = auth.get_user_by_email(email)
            
            # Update last login in Firestore
            user_ref = self.db.collection('users').document(user.uid)
            user_ref.update({
                'last_login': firestore.SERVER_TIMESTAMP
            })
            
            # Get user data from Firestore
            user_doc = user_ref.get()
            user_data = user_doc.to_dict()
            
            return {
                'success': True,
                'user': {
                    'id': user.uid,
                    'username': user_data.get('username'),
                    'email': user.email,
                    'created_at': user_data.get('created_at')
                }
            }
            
        except auth.UserNotFoundError:
            return {'success': False, 'error': 'User not found'}
        except Exception as e:
            return {'success': False, 'error': str(e)}
    
    def get_user_by_id(self, user_id):
        """Get user information by UID"""
        try:
            user_ref = self.db.collection('users').document(user_id)
            user_doc = user_ref.get()
            
            if user_doc.exists:
                user_data = user_doc.to_dict()
                user_data['id'] = user_id
                return user_data
            return None
            
        except Exception as e:
            print(f"Error getting user: {e}")
            return None
    
    def get_user_by_email(self, email):
        """Get user by email"""
        try:
            user = auth.get_user_by_email(email)
            return self.get_user_by_id(user.uid)
        except:
            return None
    
    # ==================== SCAN MANAGEMENT ====================
    
    def save_scan(self, result, user_id=None):
        """Save scan result to Firestore (only if user_id is provided)"""
        if not user_id:
            print("ℹ️ No user_id provided - scan not saved (guest user)")
            return {'success': False, 'reason': 'Guest user - not saved'}
        
        try:
            scan_data = {
                'scan_id': result.get('scan_id'),
                'user_id': user_id,
                'filename': result.get('filename'),
                'timestamp': firestore.SERVER_TIMESTAMP,
                'prediction': result.get('prediction'),
                'benign_probability': result.get('benign_probability'),
                'suspicious_probability': result.get('suspicious_probability'),
                'confidence': result.get('confidence'),
                'risk_level': result.get('risk_level', {}).get('level', 'UNKNOWN'),
                'suspicious_features': result.get('suspicious_features', []),
                'code_stats': result.get('code_stats', {}),
                'code_sample': result.get('code_sample', '')[:1000]  # Limit to 1000 chars
            }
            
            # Use scan_id as document ID for easy retrieval
            self.db.collection('scans').document(result.get('scan_id')).set(scan_data)
            
            print(f"✅ Scan saved to Firebase (user_id: {user_id})")
            return {'success': True, 'scan_id': result.get('scan_id')}
            
        except Exception as e:
            print(f"❌ Error saving scan: {e}")
            return {'success': False, 'error': str(e)}
    
    def get_scan_history(self, user_id=None, limit=50):
        """Get scan history from Firestore"""
        try:
            if user_id:
                # Get scans for specific user
                query = self.db.collection('scans')\
                    .where('user_id', '==', user_id)\
                    .limit(limit)
            else:
                # Get all scans (for admin or public view)
                query = self.db.collection('scans')\
                    .limit(limit)
            
            scans = []
            for doc in query.stream():
                scan_data = doc.to_dict()
                scan_data['id'] = doc.id
                
                # Convert Firestore timestamp to string
                if 'timestamp' in scan_data and scan_data['timestamp']:
                    scan_data['timestamp'] = scan_data['timestamp'].strftime('%Y-%m-%d %H:%M:%S')
                
                scans.append(scan_data)
            
            return scans
            
        except Exception as e:
            print(f"Error getting scan history: {e}")
            return []
    
    def get_scan_by_id(self, scan_id):
        """Get specific scan by scan_id"""
        try:
            doc = self.db.collection('scans').document(scan_id).get()
            
            if doc.exists:
                scan_data = doc.to_dict()
                scan_data['id'] = doc.id
                
                # Convert timestamp
                if 'timestamp' in scan_data and scan_data['timestamp']:
                    scan_data['timestamp'] = scan_data['timestamp'].strftime('%Y-%m-%d %H:%M:%S')
                
                return scan_data
            return None
            
        except Exception as e:
            print(f"Error getting scan: {e}")
            return None
    
    def search_scans(self, search_term, user_id=None, limit=50):
        """Search scans by filename"""
        try:
            if user_id:
                query = self.db.collection('scans')\
                    .where('user_id', '==', user_id)\
                    .limit(limit)
            else:
                query = self.db.collection('scans').limit(limit)
            
            scans = []
            for doc in query.stream():
                scan_data = doc.to_dict()
                # Filter by search term (client-side filtering)
                if search_term.lower() in scan_data.get('filename', '').lower() or \
                   search_term.lower() in scan_data.get('scan_id', '').lower():
                    scan_data['id'] = doc.id
                    if 'timestamp' in scan_data and scan_data['timestamp']:
                        scan_data['timestamp'] = scan_data['timestamp'].strftime('%Y-%m-%d %H:%M:%S')
                    scans.append(scan_data)
            
            return scans[:limit]
            
        except Exception as e:
            print(f"Error searching scans: {e}")
            return []
    
    def get_user_stats(self, user_id):
        """Get statistics for a user"""
        try:
            # Get all user scans
            scans_ref = self.db.collection('scans').where('user_id', '==', user_id)
            scans = list(scans_ref.stream())
            
            total_scans = len(scans)
            malicious_scans = sum(1 for scan in scans if scan.to_dict().get('prediction') == 'suspicious')
            benign_scans = total_scans - malicious_scans
            
            # Recent scans (last 7 days) - simplified
            # In production, use better timestamp filtering
            recent_scans = total_scans  # Placeholder
            
            return {
                'total_scans': total_scans,
                'malicious_scans': malicious_scans,
                'benign_scans': benign_scans,
                'recent_scans': recent_scans
            }
            
        except Exception as e:
            print(f"Error getting stats: {e}")
            return {
                'total_scans': 0,
                'malicious_scans': 0,
                'benign_scans': 0,
                'recent_scans': 0
            }
    
    def delete_scan(self, scan_id, user_id=None):
        """Delete a scan (with optional user verification)"""
        try:
            scan_ref = self.db.collection('scans').document(scan_id)
            scan_doc = scan_ref.get()
            
            if not scan_doc.exists:
                return False
            
            # Verify ownership if user_id provided
            if user_id:
                scan_data = scan_doc.to_dict()
                if scan_data.get('user_id') != user_id:
                    print("❌ User doesn't own this scan")
                    return False
            
            scan_ref.delete()
            return True
            
        except Exception as e:
            print(f"Error deleting scan: {e}")
            return False
    
    def get_database_stats(self):
        """Get overall database statistics"""
        try:
            # Count users
            users = list(self.db.collection('users').stream())
            total_users = len(users)
            
            # Count scans
            scans = list(self.db.collection('scans').stream())
            total_scans = len(scans)
            malicious_scans = sum(1 for scan in scans if scan.to_dict().get('prediction') == 'suspicious')
            
            return {
                'total_users': total_users,
                'total_scans': total_scans,
                'malicious_scans': malicious_scans,
                'benign_scans': total_scans - malicious_scans
            }
            
        except Exception as e:
            print(f"Error getting database stats: {e}")
            return {
                'total_users': 0,
                'total_scans': 0,
                'malicious_scans': 0,
                'benign_scans': 0
            }

    # ==================== MAINTENANCE TOOLS ====================

    def migrate_legacy_scans(self):
        """
        Maintenance: Updates old scan records to include 
        'suspicious_probability' and 'benign_probability' fields.
        Run this manually when needed to fix old data.
        """
        print("\n🔧 Starting database migration (Fix Old Scans)...")
        print("="*60)
        
        # Get scans to check
        try:
            scans = self.get_scan_history(limit=1000)
            print(f"Scanning {len(scans)} records for missing fields...")
            
            count = 0
            for scan in scans:
                # Check if migration is needed (if new fields are missing)
                if 'suspicious_probability' not in scan:
                    confidence = scan.get('confidence', 0)
                    scan_id = scan.get('scan_id') or scan.get('id')
                    
                    if scan_id:
                        # Update the database
                        self.db.collection('scans').document(scan_id).update({
                            'suspicious_probability': confidence,
                            'benign_probability': 100 - confidence
                        })
                        count += 1
                        print(f"   ✅ Fixed: {scan.get('filename', 'Unknown')} (ID: {scan_id})")
            
            if count == 0:
                print("\n✨ No updates needed. All files are already fixed!")
            else:
                print(f"\n✨ Migration complete. Updated {count} records.")
            print("="*60 + "\n")
            
        except Exception as e:
            print(f"❌ Migration failed: {e}")

# ==================== TESTING & MAINTENANCE ====================

if __name__ == '__main__':
    print("\n🔥 Firebase Database Manager")
    print("1. Test Connection & Show Stats")
    print("2. Run Migration (Fix Old Scans)")
    
    choice = input("\nEnter choice (1 or 2): ").strip()

    try:
        # Initialize database
        db = FirebaseDatabase()

        if choice == '1':
            # Test database stats
            print("\n📊 Database Stats:")
            stats = db.get_database_stats()
            print(f"   Total Users: {stats['total_users']}")
            print(f"   Total Scans: {stats['total_scans']}")
            print(f"   Malicious: {stats['malicious_scans']}")
            print(f"   Benign: {stats['benign_scans']}")
            print("\n✅ Firebase connection test successful!")

        elif choice == '2':
            # Run the migration
            db.migrate_legacy_scans()
            
        else:
            print("Invalid choice. Exiting.")

    except Exception as e:
        print(f"\n❌ Operation failed: {e}")
        print("\nMake sure you have:")
        print("1. Created a Firebase project")
        print("2. Enabled Firestore Database")
        print("3. Downloaded firebase-credentials.json")
        print("4. Installed: pip install firebase-admin")