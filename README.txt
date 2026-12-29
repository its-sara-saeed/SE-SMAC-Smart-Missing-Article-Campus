# SMAC - Smart Missing Articles Centre

A beginner-friendly Python semester project.

## Features
- First-run Admin account setup
- Student registration and login
- Duplicate usernames are blocked
- Passwords are stored as salted PBKDF2 hashes
- Lost and Found item reporting
- Common item, colour and campus-location choices
- Custom item, colour and location fields
- Private identifying clues (Admin only)
- AI-assisted possible matching using TF-IDF and Cosine Similarity
- Admin review and report status updates
- SQLite database storage

## Requirements
- Python 3.10 or newer (Python 3.14 may work depending on package availability)
- VS Code or another Python editor
- Internet for installing packages

## Run on Windows

1. Extract the ZIP file.
2. Open the extracted `SMAC_Project` folder in VS Code.
3. Open Terminal -> New Terminal.
4. Install the libraries:

   python -m pip install -r requirements.txt

5. Start the app:

   python -m streamlit run app.py

6. A browser tab should open with the SMAC application.

## First use
- The first screen asks you to create the Admin account.
- Create the Admin username and password and keep them private.
- After setup, log in as Admin.
- Use the sidebar to log out.
- Register a Student account from the Student Registration tab.

## Important project notes
- The AI match score is a suggestion, not proof that an item belongs to someone.
- Admin must manually verify private clues before handover.
- Private clues are not shown on student pages.
- This is a semester-project prototype. For real university deployment, add stronger access controls, backups, audit logs, HTTPS, and server-side account management.
- The SQLite database file `smac_database.db` is created automatically in the project folder when the app first runs.
