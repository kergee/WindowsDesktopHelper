using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.Runtime.InteropServices;
using System.Text;
using System.IO;

namespace Inspector
{
    internal static class Native
    {
        [StructLayout(LayoutKind.Sequential)]
        internal struct Point {
            public int X, Y;
            public Point(int x, int y) { X=x; Y=y; }
            public override string ToString() { return X + ", " + Y; }
        }
        [StructLayout(LayoutKind.Sequential)]
        internal struct Rect {
            public int Left, Top, Right, Bottom;
            public int Width { get { return Right - Left; } }
            public int Height { get { return Bottom - Top; } }
            public string Size { get { return Width + " × " + Height + " px"; } }
            public string Position { get { return Left + ", " + Top; } }
        }
        internal const int ExStyle=-20, Layered=0x80000, Topmost=8;
        internal const uint Alpha=2;
        internal static readonly int OwnPid = Process.GetCurrentProcess().Id;
        internal delegate bool Visitor(IntPtr h, IntPtr data);
        [DllImport("user32.dll")] internal static extern bool EnumWindows(Visitor visit, IntPtr arg);
        [DllImport("user32.dll")] internal static extern bool GetCursorPos(out Point p);
        [DllImport("user32.dll")] internal static extern IntPtr WindowFromPoint(Point p);
        [DllImport("user32.dll")] internal static extern IntPtr GetAncestor(IntPtr h, uint flag);
        [DllImport("user32.dll")] internal static extern uint GetWindowThreadProcessId(IntPtr h, out int id);
        [DllImport("user32.dll")] internal static extern bool IsWindowVisible(IntPtr h);
        [DllImport("user32.dll")] internal static extern bool IsIconic(IntPtr h);
        [DllImport("user32.dll")] internal static extern bool IsZoomed(IntPtr h);
        [DllImport("user32.dll")] internal static extern bool IsHungAppWindow(IntPtr h);
        [DllImport("user32.dll")] internal static extern uint GetDpiForWindow(IntPtr h);
        [DllImport("user32.dll")] internal static extern bool GetWindowRect(IntPtr h, out Rect r);
        [DllImport("user32.dll",CharSet=CharSet.Unicode)] static extern int GetClassName(IntPtr h, StringBuilder s, int n);
        [DllImport("user32.dll",CharSet=CharSet.Unicode)] static extern int GetWindowText(IntPtr h, StringBuilder s, int n);
        [DllImport("user32.dll",CharSet=CharSet.Unicode,SetLastError=true)] internal static extern int GetWindowLong(IntPtr h, int index);
        [DllImport("user32.dll",CharSet=CharSet.Unicode,SetLastError=true)] internal static extern int SetWindowLong(IntPtr h, int index, int v);
        [DllImport("user32.dll",SetLastError=true)] internal static extern bool SetWindowPos(IntPtr h, IntPtr order,int x,int y,int w,int height,uint flags);
        [DllImport("user32.dll",SetLastError=true)] internal static extern bool GetLayeredWindowAttributes(IntPtr h, out uint color, out byte alpha, out uint flags);
        [DllImport("user32.dll",SetLastError=true)] internal static extern bool SetLayeredWindowAttributes(IntPtr h, uint color, byte alpha, uint flags);
        [DllImport("user32.dll",CharSet=CharSet.Unicode,SetLastError=true)] static extern IntPtr SendMessageTimeout(IntPtr h,uint msg,IntPtr wp,IntPtr lp,uint flags,uint timeout,out IntPtr result);
        [DllImport("dwmapi.dll")] static extern int DwmGetWindowAttribute(IntPtr h, int a, out Rect r, int n);
        [DllImport("dwmapi.dll")] static extern int DwmGetWindowAttribute(IntPtr h, int a, out int v, int n);
        [DllImport("kernel32.dll")] static extern IntPtr OpenProcess(uint access, bool inherit, int id);
        [DllImport("kernel32.dll",CharSet=CharSet.Unicode)] static extern bool QueryFullProcessImageName(IntPtr p,int flags,StringBuilder s,ref int length);
        [DllImport("kernel32.dll")] static extern bool GetProcessTimes(IntPtr p,out long created,out long exit,out long kernel,out long user);
        [DllImport("kernel32.dll")] static extern bool CloseHandle(IntPtr h);

        internal static string Hex(IntPtr h) { return "0x" + h.ToInt64().ToString("X"); }
        internal static string ClassOf(IntPtr h) {
            var s = new StringBuilder(256);
            GetClassName(h,s,s.Capacity); return s.ToString();
        }
        // Only the top-level caption is used. No control text or input values.
        internal static string Caption(IntPtr root) {
            var s = new StringBuilder(1024);
            GetWindowText(root,s,s.Capacity);
            return s.ToString().Replace('\r',' ').Replace('\n',' ').Trim();
        }
        internal static Rect Frame(IntPtr h) {
            Rect r;
            if (DwmGetWindowAttribute(h,9,out r,16)!=0 || r.Width<=0) GetWindowRect(h,out r);
            return r;
        }
        internal static bool Cloaked(IntPtr h) {
            int v; return DwmGetWindowAttribute(h,14,out v,4)==0 && v!=0;
        }
        internal static long Started(int pid) {
            IntPtr h=OpenProcess(0x1000,false,pid);
            if (h==IntPtr.Zero) return 0;
            try {
                long start,exit,kernel,user;
                return GetProcessTimes(h,out start,out exit,out kernel,out user) ? start : 0;
            } finally { CloseHandle(h); }
        }
        internal static string ImagePath(int pid) {
            IntPtr h=OpenProcess(0x1000,false,pid);
            if (h==IntPtr.Zero) return "";
            try {
                int count=32768; var text=new StringBuilder(count);
                return QueryFullProcessImageName(h,0,text,ref count) ? text.ToString() : "";
            } finally { CloseHandle(h); }
        }
        internal static string Name(int pid,string path) {
            if (!String.IsNullOrEmpty(path)) return Path.GetFileName(path);
            try { using(var p=Process.GetProcessById(pid)) return p.ProcessName; }
            catch (Exception) { return "未知进程"; }
        }
        internal static bool ShellSurface(string cls) {
            switch(cls) {
                case "Progman": case "WorkerW": case "Shell_TrayWnd": case "Shell_SecondaryTrayWnd":
                case "#32768": case "#32769": case "tooltips_class32": case "Ghost":
                case "Windows.UI.Core.CoreWindow": case "DV2ControlHost":
                case "LockScreenBackstopFrame": case "LockScreenBackstop": return true;
                default:return false;
            }
        }
        internal static string Response(IntPtr h) {
            if (IsHungAppWindow(h)) return "无响应";
            IntPtr result;
            // WM_NULL, bounded wait, no input or document data.
            if (SendMessageTimeout(h,0,IntPtr.Zero,IntPtr.Zero,0x22,400,out result)!=IntPtr.Zero) return "响应正常";
            int error=Marshal.GetLastWin32Error();
            return error==5 ? "权限受限" : error==1400 ? "窗口已关闭" :
                (error==0 || error==1460) ? "响应超时" : "未能判断";
        }
        internal static bool IsPasswordStyle(IntPtr h, string cls) {
            return (cls.Equals("Edit",StringComparison.OrdinalIgnoreCase) ||
                    cls.StartsWith("RichEdit",StringComparison.OrdinalIgnoreCase)) &&
                    (GetWindowLong(h,-16) & 0x20)!=0;
        }
    }

    internal sealed class Target
    {
        internal IntPtr Root, Hit;
        internal int Pid, HitPid; internal uint Tid;
        internal long Start;
        internal string Title, Path, Exe, ClassName, HitClass;
        internal Native.Point? Spot;
        internal bool Valid {
            get {
                int id;
                return Native.GetWindowThreadProcessId(Root,out id)==Tid && id==Pid &&
                    Native.ClassOf(Root)==ClassName && (Start==0 || Native.Started(Pid)==Start);
            }
        }
        internal bool CanChange {
            get {
                return Start!=0 && !Native.ShellSurface(ClassName) && Valid &&
                    !Native.Cloaked(Root) && Native.IsWindowVisible(Root);
            }
        }
        internal static Target UnderPointer() {
            Native.Point p;
            if(!Native.GetCursorPos(out p)) return null;
            var t=From(Native.WindowFromPoint(p),p);
            return t!=null && t.ClassName.StartsWith("LockScreen",StringComparison.OrdinalIgnoreCase) ? null : t;
        }
        internal static Target From(IntPtr hit, Native.Point? point) {
            if (hit==IntPtr.Zero) return null;
            IntPtr root=Native.GetAncestor(hit,2);
            int pid,hid;
            uint tid=Native.GetWindowThreadProcessId(root,out pid);
            if (root==IntPtr.Zero || tid==0 || pid==0 || pid==Native.OwnPid ||
                Native.GetWindowThreadProcessId(hit,out hid)==0) return null;
            string path=Native.ImagePath(pid);
            var t=new Target {Root=root,Hit=hit,Pid=pid,HitPid=hid,Tid=tid,Start=Native.Started(pid),
                Title=Native.Caption(root),Path=path,Exe=Native.Name(pid,path),ClassName=Native.ClassOf(root),
                HitClass=Native.ClassOf(hit),Spot=point};
            if(t.Title.Length==0) t.Title="（无标题）";
            return t.Valid ? t : null;
        }
        internal string Info { get { return Exe+"    PID "+Pid; } }
        internal string HitInfo {
            get { return HitPid==Pid ? "同一进程" :
                Native.Name(HitPid,Native.ImagePath(HitPid))+"   PID "+HitPid; }
        }
        internal static List<Target> Windows() {
            var list=new List<Target>();
            Native.EnumWindows(delegate(IntPtr h,IntPtr arg) {
                if(!Native.IsWindowVisible(h) || Native.Cloaked(h) ||
                    (Native.GetWindowLong(h,Native.ExStyle)&0x80)!=0 || Native.ShellSurface(Native.ClassOf(h))) return true;
                var t=From(h,null);
                if(t!=null && (t.Title!="（无标题）" || (Native.Frame(h).Width>100 && Native.Frame(h).Height>60))) list.Add(t);
                return true;
            },IntPtr.Zero);
            return list;
        }
    }
}
