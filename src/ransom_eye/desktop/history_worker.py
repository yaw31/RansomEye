"""One history reader with bounded queues; no Tk or shared SQLite connection."""
import queue
import threading

from .incident_history import QueryCancelled
from .security import AuthenticationError

UNREADABLE='History could not be read.'


def replace(outbox,value):
    while True:
        try:outbox.put_nowait(value);return
        except queue.Full:
            try:outbox.get_nowait()
            except queue.Empty:pass


def drain(outbox):
    try:return outbox.get_nowait()
    except queue.Empty:return None


class HistoryWorker:
    def __init__(self,data,clock,*,factory=None):
        self.data=data;self.clock=clock;self.factory=factory
        self.inbox=queue.Queue(maxsize=1);self.outbox=queue.Queue(maxsize=1)
        self.closed=threading.Event();self.current=None;self.sequence=0;self.thread=None

    def submit(self,token,options):
        if self.closed.is_set():raise ValueError('History reader is closed')
        self.cancel();self.current=threading.Event()
        request=(self.sequence,token,dict(options),self.current)
        replace(self.inbox,request)
        if self.thread is None:
            self.thread=threading.Thread(target=self.work,name='RansomEye-history',daemon=True)
            try:self.thread.start()
            except Exception:self.thread=None;self.cancel();raise
        return self.sequence

    def cancel(self):
        self.sequence+=1
        if self.current is not None:self.current.set()
        self.current=None;drain(self.inbox);drain(self.outbox)

    def take(self):return drain(self.outbox)

    def close(self):
        self.closed.set();self.cancel()  # Never join a reader from the UI thread.

    def work(self):
        from .service import DesktopService
        service=None
        try:
            while not self.closed.is_set():
                try:request=self.inbox.get(timeout=.1)
                except queue.Empty:continue
                identity,token,options,cancel=request
                if cancel.is_set() or self.closed.is_set():continue
                try:
                    if service is None:service=(self.factory or DesktopService)(self.data,clock=self.clock)
                    value=service.incident_page(token,cancel=cancel,**options);kind='result'
                except QueryCancelled:continue
                except AuthenticationError:kind='auth';value=None
                except ValueError as exc:kind='error';value=str(exc)[:1000]
                except Exception:kind='error';value=UNREADABLE  # the desktop words it for the reader's role
                if not cancel.is_set() and not self.closed.is_set():replace(self.outbox,(identity,kind,value))
        finally:
            if service is not None:service.close()
