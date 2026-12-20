"""First-run defaults for setting up protection (D-026).

Where the desktop keeps its data without --data-dir, which folder it offers to
protect, which folders it offers for decoys when the whole computer is
protected (D-030), and where the bundled detection model sits. These only fill
in the setup page; detection and response never consult them.
"""
import json
import os
from pathlib import Path
import uuid

from ransom_eye.dataset.run_manifest import file_sha256

APP_ROOT = Path(__file__).resolve().parents[3]
BUNDLED_MODEL = APP_ROOT/'models'/'detection'/'phase3'
FOLDERID_DOCUMENTS = uuid.UUID('FDD39AD0-238F-46AF-ADB4-6C85480369C7')
FOLDERID_DESKTOP = uuid.UUID('B4BFCC3A-DB2C-424C-B029-7FE99A87C641')
FOLDERID_PICTURES = uuid.UUID('33E28130-4E1E-4676-835A-98395C3BC3BB')
MODEL_FILES = ('main_rf.joblib', 'main_xgboost.joblib')


def default_data_dir(environ=None):
    """%LOCALAPPDATA%\\RansomEye, or the same place under the home folder."""
    environ = os.environ if environ is None else environ
    base = environ.get('LOCALAPPDATA')
    return (Path(base) if base else Path.home()/'AppData'/'Local')/'RansomEye'


def known_documents():
    """The Documents known folder from Windows, which follows OneDrive redirection; None elsewhere."""
    return known_folder(FOLDERID_DOCUMENTS)


def known_folder(folder_id):
    """A Windows known folder's path, which follows OneDrive redirection; None elsewhere."""
    if os.name != 'nt':
        return None
    import ctypes
    from ctypes import wintypes

    class GUID(ctypes.Structure):
        _fields_ = [('data1', wintypes.DWORD), ('data2', wintypes.WORD), ('data3', wintypes.WORD),
                    ('data4', ctypes.c_ubyte*8)]

    shell32, ole32 = ctypes.WinDLL('shell32'), ctypes.WinDLL('ole32')
    shell32.SHGetKnownFolderPath.argtypes = [ctypes.POINTER(GUID), wintypes.DWORD, wintypes.HANDLE,
                                             ctypes.POINTER(ctypes.c_wchar_p)]
    shell32.SHGetKnownFolderPath.restype = ctypes.c_long
    guid, path = GUID.from_buffer_copy(folder_id.bytes_le), ctypes.c_wchar_p()
    try:
        if shell32.SHGetKnownFolderPath(ctypes.byref(guid), 0, None, ctypes.byref(path)) != 0:
            return None
        return path.value
    finally:
        ole32.CoTaskMemFree(ctypes.cast(path, ctypes.c_void_p))


def documents_folder(known=known_documents):
    """The folder the setup page offers to protect: Documents, else ~/Documents."""
    try:
        value = known()
    except (OSError, AttributeError):
        value = None
    return Path(value) if value else Path.home()/'Documents'


def decoy_folders(known=known_folder):
    """The folders setup offers for decoys with the whole computer protected (D-030):
    Documents, Desktop and Pictures, those that exist, each once."""
    folders = []
    for folder_id, name in ((FOLDERID_DOCUMENTS, 'Documents'), (FOLDERID_DESKTOP, 'Desktop'),
                            (FOLDERID_PICTURES, 'Pictures')):
        try:
            value = known(folder_id)
        except (OSError, AttributeError):
            value = None
        path = Path(value) if value else Path.home()/name
        if path.is_dir() and path not in folders:
            folders.append(path)
    return folders


def model_check(folder):
    """'AVAILABLE', 'MISSING' or 'CHANGED' by the frozen hashes, without loading the models.

    For the setup page only; setup itself loads the model with ModelBundle.load,
    which checks the same hashes.
    """
    folder = Path(folder)
    if not (folder/'model_manifest.json').is_file():
        return 'MISSING'
    try:
        hashes = json.loads((folder/'model_manifest.json').read_text(encoding='utf-8'))['model_files_sha256']
        if any(file_sha256(folder/name) != hashes[name] for name in MODEL_FILES):
            return 'CHANGED'
    except (OSError, ValueError, KeyError, TypeError):
        return 'CHANGED'
    return 'AVAILABLE'
