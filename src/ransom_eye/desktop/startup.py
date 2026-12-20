"""Desktop resource ownership and readable startup failure reporting."""
import sys

from .runtime_check import describe

APP_ID='RansomEye.Desktop'


def taskbar_identity(set_id=None):
    """Give this process its own taskbar identity, so Windows shows the RansomEye icon (D-032).

    Without it the window is grouped under python.exe and the taskbar shows
    Python's icon (D-032 VM check). False where it is not supported.
    """
    if set_id is None:
        if sys.platform!='win32':return False
        import ctypes
        set_id=ctypes.windll.shell32.SetCurrentProcessExplicitAppUserModelID
    try:return set_id(APP_ID)==0
    except (AttributeError,OSError):return False


def register_desktop(service):
    """Record this desktop so the monitor never ranks or pauses it (D-034); returns the identity, or None.

    A desktop that cannot be recorded still runs: the monitor then treats it like any other program.
    """
    area=getattr(service,'area',None)
    if area is None:return None
    try:
        from ransom_eye.response import desktop_process
        return desktop_process.register(area)
    except Exception as exc:
        print('RansomEye could not record the desktop for the monitor. '+describe(exc),file=sys.stderr)
        return None


def open_running_desktop(service):
    """D-093: when a desktop is already open on this data folder (perhaps hidden in the tray), ask it to come to the
    front and return True, so the shortcut never starts a second desktop with its own alerts and tray icon."""
    area=getattr(service,'area',None)
    if area is None:return False
    try:
        from ransom_eye.response import desktop_process
        if desktop_process.running(area) is None:return False
        desktop_process.request_open(area)
        return True
    except Exception:
        return False  # when in doubt, open this desktop


def unregister_desktop(service,identity):
    if identity is None:return
    try:
        from ransom_eye.response import desktop_process
        desktop_process.unregister(service.area,identity)
    except Exception:
        pass  # a stale entry names a process that has ended, so it can never match another one


def load_runtime():
    import tkinter as tk
    from .service import DesktopService
    from .ui import Desktop
    return tk,DesktopService,Desktop


def require_two_step(service):
    """D-076: a desktop install always requires two-step sign-in. An earlier version could switch it off on Users,
    so every start switches it back on before anyone signs in."""
    security=getattr(service,'security',None)
    if security is not None:security.require_two_step()


def launch(data_dir,*,no_tray=False):
    root=service=desktop=tk=registered=None;code=0;stage='dependency loading'
    try:
        tk,service_type,desktop_type=load_runtime()
        stage='Tk initialization'
        taskbar_identity()  # before the first window
        root=tk.Tk();root.withdraw()
        stage='account storage initialization'
        service=service_type(data_dir)
        if open_running_desktop(service):return 0  # D-093: one desktop per data folder; that one comes forward
        require_two_step(service)
        registered=register_desktop(service)
        stage='desktop construction'
        desktop=desktop_type(root,service)
        stage='tray setup'
        if not no_tray:
            from .tray import Tray
            desktop.attach_tray(Tray())
        root.deiconify();stage='desktop event loop';root.mainloop()
    except KeyboardInterrupt:code=130
    except Exception as exc:
        code=2
        print('RansomEye desktop failed during '+stage+'. '+describe(exc),file=sys.stderr)
        print('Check the local runtime with: python -m ransom_eye.desktop --check-runtime',file=sys.stderr)
    finally:
        # Each fallback still runs if an earlier close fails. SQLite close is idempotent.
        unregister_desktop(service,registered)
        for name,resource in [('desktop',desktop),('account store',service)]:
            if resource is None:continue
            try:resource.close()
            except Exception as exc:
                if not code:code=2
                print('RansomEye '+name+' cleanup failed. '+describe(exc),file=sys.stderr)
        if root is not None:
            try:
                # Desktop.close normally destroys it first.
                try:exists=root.winfo_exists()
                except tk.TclError:exists=False
                if exists:root.destroy()
            except Exception as exc:
                if not code:code=2
                print('RansomEye window cleanup failed. '+describe(exc),file=sys.stderr)
    return code
