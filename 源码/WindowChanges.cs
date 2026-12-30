using System;
using System.Collections.Generic;
using System.Runtime.InteropServices;
using System.Threading;

namespace Inspector
{
    // All writes run on a worker thread, under the same lock as rollback.
    internal sealed class WindowChanges
    {
        internal struct Layer {
            internal bool Present, Supported;
            internal uint Color, Flags;
            internal byte Opacity;
            internal int Percent { get { return (int)Math.Round(Opacity*100.0/255); } }
            internal static Layer Read(IntPtr h) {
                var a=new Layer {Supported=true,Opacity=255,Present=(Native.GetWindowLong(h,Native.ExStyle)&Native.Layered)!=0};
                if(a.Present) {
                    a.Supported=Native.GetLayeredWindowAttributes(h,out a.Color,out a.Opacity,out a.Flags);
                    if((a.Flags&Native.Alpha)==0) a.Opacity=255;
                }
                return a;
            }
            internal bool Same(Layer other) {
                return Supported && other.Supported && other.Present==Present && other.Flags==Flags &&
                    other.Opacity==Opacity && ((Flags&1)==0 || other.Color==Color);
            }
        }
        sealed class Change {
            internal Target Window;
            internal bool PinDirty, InitialPin, LastPin, LayerDirty;
            internal Layer InitialLayer, LastLayer;
        }
        readonly Dictionary<IntPtr,Change> modified=new Dictionary<IntPtr,Change>();
        readonly object gate=new object();
        bool closed;
        static string Failure() {
            int n=Marshal.GetLastWin32Error();
            return n==5 ? "系统拒绝修改该窗口，可能权限不足" : "窗口未接受更改（错误 "+n+"）";
        }
        static string WriteLayer(IntPtr h,Layer a) {
            int style=Native.GetWindowLong(h,Native.ExStyle);
            bool was=(style&Native.Layered)!=0;
            if(was!=a.Present) {
                int next=a.Present ? style|Native.Layered : style&~Native.Layered;
                Native.SetWindowLong(h,Native.ExStyle,next);
                if(((Native.GetWindowLong(h,Native.ExStyle)&Native.Layered)!=0)!=a.Present) return Failure();
            }
            if(a.Present && !Native.SetLayeredWindowAttributes(h,a.Color,a.Opacity,a.Flags)) {
                string error=Failure();
                if(!was) Native.SetWindowLong(h,Native.ExStyle,Native.GetWindowLong(h,Native.ExStyle)&~Native.Layered);
                return error;
            }
            return Layer.Read(h).Same(a) ? null : "目标应用未保留指定的不透明度";
        }
        internal static bool Pinned(IntPtr h) { return (Native.GetWindowLong(h,Native.ExStyle)&Native.Topmost)!=0; }
        static string Pin(Target window,bool on) {
            // No resize, move or activation. A queued request can succeed without
            // changing the actual topmost state. Verify before reporting success.
            IntPtr h=window.Root,order=new IntPtr(on ? -1 : -2);
            // Windows can still be arranging a newly created window. Bound the
            // retries and always request the same state for the original HWND.
            foreach(int wait in new[]{220,480,850,950}) {
                if(!window.Valid || Native.IsHungAppWindow(h)) break;
                if(Pinned(h)==on) return null;
                if(!Native.SetWindowPos(h,order,0,0,0,0,0x4013)) return Failure();
                var watch=System.Diagnostics.Stopwatch.StartNew();
                while(watch.ElapsedMilliseconds<wait) {
                    if(Pinned(h)==on && window.Valid) return null;
                    Thread.Sleep(15);
                }
            }
            return window.Valid && Pinned(h)==on ? null : "未能确认目标窗口的置顶状态，请刷新后重试";
        }
        internal bool Dirty(Target t) {
            lock(gate) {
                Change c;
                return modified.TryGetValue(t.Root,out c) && c.Window.Valid && (c.PinDirty || c.LayerDirty);
            }
        }
        // null = toggle topmost, 35..100 = opacity, 0 = restore both
        internal string Apply(Target t,int? percent) {
            lock(gate) {
                if(closed || t==null || !t.Valid) return "窗口已关闭，请重新选取";
                if(percent==0) return Restore(t.Root);
                if(!t.CanChange || Native.IsHungAppWindow(t.Root)) return "此窗口仅支持查看";
                if(percent.HasValue && (percent<35 || percent>100)) return "不透明度范围为 35% 到 100%";
                Change c;
                if(!modified.TryGetValue(t.Root,out c) || !c.Window.Valid) {
                    c=new Change {Window=t};
                    modified[t.Root]=c;
                }
                if(!percent.HasValue) {
                    bool before=Pinned(t.Root);
                    if(!c.PinDirty || before!=c.LastPin) c.InitialPin=before;
                    string error=Pin(t,!before);
                    if(error!=null) return error;
                    c.LastPin=!before; c.PinDirty=c.LastPin!=c.InitialPin;
                    return c.LastPin ? "目标窗口已置顶" : "目标窗口已取消置顶";
                }
                Layer old=Layer.Read(t.Root);
                if(!old.Supported) return "应用自行绘制透明效果，已跳过调整";
                if(!c.LayerDirty || !old.Same(c.LastLayer)) c.InitialLayer=old;
                Layer next=c.InitialLayer;
                if(percent!=c.InitialLayer.Percent) {
                    next.Present=true; next.Flags|=Native.Alpha;
                    next.Opacity=(byte)Math.Round(percent.Value*255.0/100);
                }
                string problem=WriteLayer(t.Root,next);
                if(problem!=null) return problem;
                c.LastLayer=next; c.LayerDirty=!next.Same(c.InitialLayer);
                return "目标窗口不透明度已设为 "+next.Percent+"%";
            }
        }
        string Restore(IntPtr h) {
            Change c;
            if(!modified.TryGetValue(h,out c)) return "没有需要恢复的更改";
            string error=null;
            bool external=false;
            if(c.Window.Valid) {
                if(c.LayerDirty) {
                    if(!Layer.Read(h).Same(c.LastLayer)) { external=true; c.LayerDirty=false; }
                    else { error=WriteLayer(h,c.InitialLayer); c.LayerDirty=error!=null; }
                }
                if(c.PinDirty && c.Window.Valid) {
                    if(Pinned(h)!=c.LastPin) { external=true; c.PinDirty=false; }
                    else {
                        string problem=Pin(c.Window,c.InitialPin);
                        c.PinDirty=problem!=null; error=error ?? problem;
                    }
                }
            }
            if(error==null) modified.Remove(h);
            return error ?? (external ? "已保留应用自行更改的状态" : "已恢复原来的窗口状态");
        }
        internal void Finish() {
            lock(gate) {
                closed=true;
                foreach(IntPtr h in new List<IntPtr>(modified.Keys)) Restore(h);
            }
        }
    }
}
