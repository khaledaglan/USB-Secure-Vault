import os
import pyzipper
from pathlib import Path
import logging

class FileBackupManager:
    """Manages password-protected ZIP backups of data files."""
    
    def __init__(self):
        self._logger = logging.getLogger("usb_secure_vault.file_backup")

    def create_secure_zip(self, source_dir: str, output_path: str, password: str) -> bool:
        """Compresses source_dir into a password-protected zip file using pyzipper."""
        try:
            source_path = Path(source_dir).resolve()
            output_path_resolved = Path(output_path).resolve()
            
            self._logger.info(f"Creating secure ZIP from {source_path} to {output_path_resolved}")
            
            with pyzipper.AESZipFile(output_path_resolved,
                                     'w',
                                     compression=pyzipper.ZIP_DEFLATED,
                                     encryption=pyzipper.WZ_AES) as zf:
                zf.setpassword(password.encode('utf-8'))
                
                # Walk the directory
                for root, dirs, files in os.walk(source_path):
                    for file in files:
                        # Skip if the file being written is in the same dir and has the same output name
                        file_path = Path(root) / file
                        if file_path == output_path_resolved:
                            continue
                            
                        # Arcname should be relative to the source path
                        arcname = file_path.relative_to(source_path)
                        zf.write(file_path, arcname)
            
            self._logger.info(f"Secure ZIP created successfully: {output_path_resolved}")
            return True
        except Exception as e:
            self._logger.error(f"Error creating secure ZIP: {e}")
            return False

    def extract_secure_zip(self, zip_filepath: str, extract_to: str, password: str) -> bool:
        """Extracts a password-protected zip file to the specified directory."""
        try:
            zip_path = Path(zip_filepath).resolve()
            extract_path = Path(extract_to).resolve()
            
            self._logger.info(f"Extracting secure ZIP from {zip_path} to {extract_path}")
            
            # Ensure extraction dir exists
            os.makedirs(extract_path, exist_ok=True)
            
            with pyzipper.AESZipFile(zip_path, 'r') as zf:
                zf.setpassword(password.encode('utf-8'))
                zf.extractall(extract_path)
                
            self._logger.info("Extraction completed successfully.")
            return True
        except RuntimeError as e:
            self._logger.error(f"RuntimeError extracting secure ZIP (possibly bad password): {e}")
            return False
        except Exception as e:
            self._logger.error(f"Error extracting secure ZIP: {e}")
            return False
