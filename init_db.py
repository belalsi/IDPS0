import pymysql
import os
import bcrypt
import re
from config import Config

def init_db():
    print("Connecting to MySQL to initialize database...")
    try:
        # Connect without DB to create it
        conn = pymysql.connect(
            host=Config.DB_HOST,
            port=int(Config.DB_PORT),
            user=Config.DB_USER,
            password=Config.DB_PASS,
            autocommit=True
        )
        cursor = conn.cursor()
        
        # Create Database
        cursor.execute(f"CREATE DATABASE IF NOT EXISTS {Config.DB_NAME} CHARACTER SET utf8mb4 COLLATE utf8mb4_unicode_ci")
        print(f"Ensured database {Config.DB_NAME} exists.")
        
        cursor.execute(f"USE {Config.DB_NAME}")
        
        # Read schema from database.sql
        with open('database.sql', 'r', encoding='utf-8') as f:
            sql_script = f.read()
        
        # Remove comments and empty lines
        statements = []
        current_statement = ""
        for line in sql_script.splitlines():
            line = line.strip()
            if not line or line.startswith('--'):
                continue
            current_statement += line + " "
            if line.endswith(';'):
                statements.append(current_statement.strip())
                current_statement = ""

        for statement in statements:
            try:
                if statement:
                    cursor.execute(statement)
            except Exception as se:
                print(f"Statement execution error: {se} (Statement: {statement[:50]}...)")
        
        # Create/update admin user with password hash
        admin_password = "admin123"
        password_hash = bcrypt.hashpw(admin_password.encode('utf-8'), bcrypt.gensalt()).decode('utf-8')
        
        # Check if admin exists
        cursor.execute("SELECT id FROM users WHERE username = 'admin'")
        admin_exists = cursor.fetchone()
        
        if admin_exists:
            cursor.execute("UPDATE users SET password_hash = %s, is_active = 1 WHERE username = 'admin'", (password_hash,))
            print("Admin user password updated.")
        else:
            cursor.execute(
                "INSERT INTO users (username, password_hash, full_name, email, role, is_active) VALUES (%s, %s, %s, %s, %s, %s)",
                ('admin', password_hash, 'مدير النظام', 'admin@cyberidps.local', 'admin', 1)
            )
            print("Admin user created.")
        
        conn.commit()
        conn.close()
        print("Database initialized successfully.")
        print(f"Login: admin / {admin_password}")
        
    except Exception as e:
        print(f"Error initializing database: {e}")

if __name__ == "__main__":
    init_db()
