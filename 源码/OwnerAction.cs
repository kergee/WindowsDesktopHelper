using System;
using System.IO;
using System.Diagnostics;
using System.Linq;
using System.Management;
using System.Runtime.InteropServices;
using System.Security.Principal;
using System.Threading;
using System.Collections.Generic;

namespace Inspector {
    // Each confirmed PID must still refer to the original process and an open item.
    // Never expand a selection to other instances, descendants or newly discovered PIDs.
    internal static class OwnerAction {
        [DllImport("kernel32.dll",SetLastError=true)] static extern bool IsProcessCritical(IntPtr h,out bool critical);
        [DllImport("kernel32.dll",SetLastError=true)] static extern IntPtr OpenProcess(uint access,bool inherit,int pid);
        [DllImport("kernel32.dll")] static extern bool CloseHandle(IntPtr handle);
        internal static bool Candidate(Holder owner) {return owner!=null && Rule(owner)==null && owner.Restriction==null;}
        static string Rule(Holder owner) {
            if(owner.Pid==Native.OwnPid) return "不能终止本工具自身";
            if(owner.Pid<=4 || owner.Start<=0 || String.IsNullOrEmpty(owner.Image)) return "无法确认进程身份或属于系统进程";
            if(owner.Items.Count==0) return "没有关联路径";
            string win=Environment.GetFolderPath(Environment.SpecialFolder.Windows);
            if(owner.Image.StartsWith(@"\\") || owner.Exe.Equals("explorer.exe",StringComparison.OrdinalIgnoreCase))
                return "系统外壳或非本地程序，仅可查看";
            if(owner.Image.StartsWith(win+"\\",StringComparison.OrdinalIgnoreCase)) {
                string rel=owner.Image.Substring(win.Length+1);
                if(!new[]{@"System32\cmd.exe",@"SysWOW64\cmd.exe",
                    @"System32\WindowsPowerShell\v1.0\powershell.exe",@"SysWOW64\WindowsPowerShell\v1.0\powershell.exe"}
                    .Contains(rel,StringComparer.OrdinalIgnoreCase)) return "Windows 组件，仅可查看";
            }
            return null;
        }
        static string Check(Holder owner,Process p,IntPtr handle) {
            string reason=Rule(owner);
            if(reason!=null) return reason;
            bool critical;
            using(var me=Process.GetCurrentProcess()) {
                if(handle==IntPtr.Zero || p.HasExited || Native.Started(owner.Pid)!=owner.Start ||
                   !String.Equals(Native.ImagePath(owner.Pid),owner.Image,StringComparison.OrdinalIgnoreCase))
                    return "进程已退出、身份变化或无法访问";
                if(p.SessionId==0 || p.SessionId!=me.SessionId) return "服务或其他登录会话";
                if(!IsProcessCritical(handle,out critical) || critical) return "关键进程或无法确认保护状态";
                if(!OwnProcess(owner.Pid)) return "不属于当前用户";
            }
            return null;
        }
        internal static void Assess(Scan scan,CancellationToken token) {
            foreach(var owner in scan.People.Values) {
                token.ThrowIfCancellationRequested();
                owner.Restriction=scan.Guard ?? (scan.Missed>0 ? "检测不完整，请缩小范围" : Rule(owner));
                if(owner.Restriction!=null) continue;
                IntPtr handle=OpenProcess(0x1000,false,owner.Pid);
                try {
                    using(var p=Process.GetProcessById(owner.Pid)) {
                        owner.Restriction=Check(owner,p,handle);
                        if(owner.Restriction==null) owner.HasWindow=p.MainWindowHandle!=IntPtr.Zero;
                    }
                } catch(Exception) {owner.Restriction="无法核对进程权限或进程已退出";}
                finally {if(handle!=IntPtr.Zero) CloseHandle(handle);}
            }
        }
        static bool OwnProcess(int pid) {
            using(var self=WindowsIdentity.GetCurrent())
            using(var item=new ManagementObject("Win32_Process.Handle='"+pid+"'"))
            using(var res=item.InvokeMethod("GetOwnerSid",null,null)) {
                return res!=null && Convert.ToUInt32(res["ReturnValue"])==0 &&
                    String.Equals((string)res["Sid"],self.User.Value,StringComparison.OrdinalIgnoreCase);
            }
        }
        static Scan Refresh(Scan approved) {
            if(approved.Guard!=null || approved.Missed>0 || approved.Entries.Count==0) throw new IOException("检测不完整或目标受保护。");
            var fresh=Usage.Inspect(approved.PathName,CancellationToken.None);
            if(fresh.Guard!=null || fresh.Missed!=0 || fresh.Entries.Count==0 ||
                !fresh.Entries[0].Data.SameId(approved.Entries[0].Data)) throw new IOException("目标已变化，请重新检测。");
            return fresh;
        }
        internal enum Scope { All,Delete,Unlock }
        static bool StillOpen(Holder owner,Holder found,Scope scope) {
            var known=owner.Items.ToDictionary(x=>x.Path,StringComparer.Ordinal);
            foreach(var e in found.Items) {
                Entry old;
                if(!known.TryGetValue(e.Path,out old) || !e.Data.SameId(old.Data)) continue;
                bool write=scope==Scope.Unlock && old.WriteOnlyConflict && e.WriteOnlyConflict;
                if(scope!=Scope.All && !write && !(old.Blocked && e.Blocked)) continue;
                using(var h=LocalIO.Open(e.Path)) {
                    if(h.IsInvalid || !old.Data.SameId(LocalIO.Meta(h))) continue;
                    var ids=LocalIO.Owners(h);
                    if(ids==null || !ids.Contains(owner.Pid)) continue;
                    if(scope==Scope.All) return true;
                    if(write) {
                        if(LocalIO.WriteConflict(e.Path)) return true;
                        continue;
                    }
                    int error=LocalIO.Probe(e.Path);
                    if(error==32 || error==33) return true;
                }
            }
            return false;
        }
        static string Apply(Scan approved,Scan fresh,Holder owner,bool force,Scope scope) {
            Holder found;
            if(!Candidate(owner) || !approved.People.ContainsKey(owner.Pid) || approved.People[owner.Pid]!=owner ||
               !fresh.People.TryGetValue(owner.Pid,out found) || !owner.Same(found) || !Candidate(found))
                throw new IOException("原进程已退出或占用已变化。");
            using(var p=Process.GetProcessById(owner.Pid)) {
                IntPtr h=p.Handle;
                var reason=Check(owner,p,h);
                if(reason!=null) throw new IOException(reason);
                if(!StillOpen(owner,found,scope) || p.HasExited || Native.Started(owner.Pid)!=owner.Start)
                    throw new IOException("原占用已解除或发生变化，已跳过。");
                if(force) {
                    p.Kill();
                    if(!p.WaitForExit(2200)) throw new IOException("进程正在退出，请稍后复检。");
                    return "已终止";
                }
                if(p.MainWindowHandle==IntPtr.Zero) throw new IOException("无主窗口，无法请求正常关闭。");
                if(!p.CloseMainWindow()) throw new IOException("应用未接受正常关闭请求，请先处理它的弹窗。");
                return p.WaitForExit(1500) ? "所选进程已退出" : "已请求关闭，请留意应用保存提示，完成后重新检测";
            }
        }
        internal static string Act(Scan approved,Holder owner,bool force) {
            return Apply(approved,Refresh(approved),owner,force,Scope.All);
        }
        internal static string EndSelected(Scan approved,Holder[] chosen,Scope scope,bool force=true) {
            var fresh=Refresh(approved);
            var skipped=new List<string>();
            int ended=0;
            foreach(var item in chosen.Distinct()) {
                try {
                    if(!force && !item.HasWindow) continue;
                    Apply(approved,fresh,item,force,scope);ended++;
                }
                catch(Exception e) {skipped.Add(item.Name+"  "+e.Message);}
            }
            return (force?"已终止 ":"已请求正常关闭 ")+ended+" 个，跳过或未完成 "+skipped.Count+" 个。"+
                (!force?"请留意应用的保存提示。":"")+
                (skipped.Count==0 ? "" : "\n"+String.Join("\n",skipped));
        }
    }
}
