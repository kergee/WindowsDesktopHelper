using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.IO;
using System.Management;
using System.Runtime.InteropServices;
using System.Security.Cryptography.X509Certificates;
using System.Text.RegularExpressions;
using System.Windows.Automation;

namespace Inspector
{
    internal sealed class ElementInfo
    {
        internal string Kind="未提供控件类型", Source="—";
        internal bool Password;
        internal static ElementInfo Read(Target t) {
            var info=new ElementInfo();
            if(!t.Spot.HasValue) { info.Kind="拖动准星到控件上可识别类型"; return info; }
            var point=t.Spot.Value;
            if(!t.Valid || Native.GetAncestor(t.Hit,2)!=t.Root || Native.ClassOf(t.Hit)!=t.HitClass)
                return info;
            info.Password=Native.IsPasswordStyle(t.Hit,t.HitClass);
            if(info.Password) { info.Kind="密码输入框"; info.Source="Win32"; return info; }
            info.Kind=t.HitClass+"（窗口类）";
            bool same=Native.WindowFromPoint(point)==t.Hit;
            if(!same && t.Hit==t.Root) {info.Kind="取点位置已被遮挡，请重新选取";return info;}
            // Request only classification metadata. Never ask providers for Name, Text or Value.
            var cache=new CacheRequest {TreeScope=TreeScope.Element,AutomationElementMode=AutomationElementMode.None};
            cache.Add(AutomationElement.ControlTypeProperty);
            cache.Add(AutomationElement.IsPasswordProperty);
            cache.Add(AutomationElement.FrameworkIdProperty);
            cache.Add(AutomationElement.ProcessIdProperty);
            try {
                using(cache.Activate()) {
                    var el=same ? AutomationElement.FromPoint(new System.Windows.Point(point.X,point.Y)) :
                        AutomationElement.FromHandle(t.Hit);
                    if(el==null || (same && Native.WindowFromPoint(point)!=t.Hit) || Native.GetAncestor(t.Hit,2)!=t.Root) return info;
                    var e=el.Cached;
                    if(e.ProcessId==Native.OwnPid) return info;
                    info.Password=e.IsPassword;
                    info.Source=String.IsNullOrWhiteSpace(e.FrameworkId) ? "UI Automation" : e.FrameworkId;
                    string kind=e.ControlType==null ? "" : e.ControlType.ProgrammaticName.Replace("ControlType.","");
                    info.Kind=info.Password ? "密码输入框" : Friendly(kind);
                }
            } catch(Exception) { /* provider unavailable: keep the Win32 fallback */ }
            return info;
        }
        static string Friendly(string kind) {
            switch(kind) {
                case "Edit": return "输入框 · Edit";
                case "Text": return "文本 · Text";
                case "Button": return "按钮 · Button";
                case "Window": return "窗口 · Window";
                case "Pane": return "面板 · Pane";
                case "Document": return "文档 · Document";
                case "Hyperlink": return "链接 · Hyperlink";
                case "CheckBox": return "复选框 · CheckBox";
                case "List": return "列表 · List";
                case "ListItem": return "列表项 · ListItem";
                case "ComboBox": return "组合框 · ComboBox";
                case "TabItem": return "标签页 · TabItem";
                case "Image": return "图像 · Image";
                case "MenuItem": return "菜单项 · MenuItem";
                case "": return "类型未知";
                default:return kind;
            }
        }
    }

    internal sealed class Family
    {
        internal string Parent="未能读取", Children="未能读取";
        internal static ManagementObjectSearcher Query(string fields,string filter) {
            var q=new ManagementObjectSearcher("SELECT "+fields+" FROM Win32_Process WHERE "+filter);
            q.Options.Timeout=TimeSpan.FromSeconds(3);
            q.Options.ReturnImmediately=true;
            return q;
        }
        internal static Family Read(Target t) {
            var f=new Family();
            int parent=0;
            if(!t.Valid) return f;
            using(var q=Query("ParentProcessId","ProcessId="+t.Pid))
            using(var rows=q.Get()) {
                foreach(ManagementObject row in rows) using(row) parent=Convert.ToInt32(row["ParentProcessId"]);
            }
            if(parent>0) {
                long birth=Native.Started(parent);
                f.Parent=(birth!=0 && t.Start!=0 && birth>t.Start ? "原进程已退出，PID 已复用" :
                    Native.Name(parent,Native.ImagePath(parent)))+"    PID "+parent;
            }
            var children=new List<string>();
            using(var q=Query("Name,ProcessId","ParentProcessId="+t.Pid))
            using(var rows=q.Get()) {
                foreach(ManagementObject row in rows) using(row) {
                    int id=Convert.ToInt32(row["ProcessId"]);
                    long birth=Native.Started(id);
                    if(birth>0 && birth<t.Start) continue;
                    children.Add(row["Name"]+"    PID "+id);
                }
            }
            children.Sort(StringComparer.OrdinalIgnoreCase);
            f.Children=children.Count==0 ? "无直接子进程" : children.Count+" 个直接子进程\n"+String.Join("\n",children);
            return f;
        }
        internal static string Command(Target t) {
            if(!t.Valid || t.Start==0) return "无法确认进程身份";
            using(var q=Query("CommandLine","ProcessId="+t.Pid))
            using(var rows=q.Get()) {
                foreach(ManagementObject row in rows) using(row) {
                    string s=Convert.ToString(row["CommandLine"]);
                    if(t.Valid && !String.IsNullOrWhiteSpace(s)) return Filter(s);
                }
            }
            return "无法读取，进程已退出或权限不足";
        }
        internal static string Filter(string text) {
            // Drop the remainder, not just one word, when a likely secret option appears.
            var match=Regex.Match(text,@"(?i)(?:password|passwd|pwd|passphrase|token|access[-_]?key|api[-_]?key|secret|authorization|cookie|bearer|credentials?|[?&]|(?:^|\s)[-/]p(?:\s|:|=)|://[^\s/]+@)");
            return match.Success ? text.Substring(0,match.Index)+"〔可能包含敏感参数，后续已隐藏〕" : text;
        }
    }

    internal sealed class Signature
    {
        [StructLayout(LayoutKind.Sequential,CharSet=CharSet.Unicode)]
        struct FileInfo {
            internal uint Size;
            [MarshalAs(UnmanagedType.LPWStr)] internal string Path;
            internal IntPtr File,Subject;
        }
        [StructLayout(LayoutKind.Sequential)]
        struct Data {
            internal uint Size;
            internal IntPtr Policy,Client;
            internal uint UI,Revocation,Choice;
            internal IntPtr Info;
            internal uint StateAction;
            internal IntPtr State,Url;
            internal uint Flags,Context;
            internal IntPtr SignatureSettings;
        }
        [DllImport("wintrust.dll", ExactSpelling=true)]
        static extern int WinVerifyTrust(IntPtr hwnd,ref Guid action, ref Data data);
        static int Verify(string file) {
            var action=new Guid("00AAC56B-CD44-11d0-8CC2-00C04FC295EE");
            var fi=new FileInfo {Size=(uint)Marshal.SizeOf(typeof(FileInfo)),Path=file};
            var data=new Data {Size=(uint)Marshal.SizeOf(typeof(Data)),UI=2,Choice=1,Flags=0x1010,
                Info=Marshal.AllocHGlobal((int)fi.Size)};
            try {
                Marshal.StructureToPtr(fi,data.Info,false);
                // No UI, cached trust data only. We check the embedded file signature.
                return WinVerifyTrust(new IntPtr(-1),ref action,ref data);
            } finally {
                Marshal.DestroyStructure(data.Info,typeof(FileInfo));
                Marshal.FreeHGlobal(data.Info);
            }
        }
        internal string Signer="—", Company="—", Version="—", Status="无法访问程序文件";
        internal static Signature Read(string path) {
            var s=new Signature();
            if(String.IsNullOrEmpty(path) || path.StartsWith(@"\\") || !File.Exists(path)) return s;
            try {
                var v=FileVersionInfo.GetVersionInfo(path);
                if(!String.IsNullOrWhiteSpace(v.CompanyName)) s.Company=v.CompanyName;
                if(!String.IsNullOrWhiteSpace(v.FileVersion)) s.Version=v.FileVersion;
            } catch(Exception) { }
            int result=Verify(path);
            if(result==0) s.Status="离线验证通过";
            else if((uint)result==0x800B0100) s.Status="未找到嵌入签名";
            else s.Status="未通过离线验证（0x"+result.ToString("X8")+"）";
            try {
                using(var cert=X509Certificate.CreateFromSignedFile(path))
                using(var signer=new X509Certificate2(cert)) s.Signer=signer.GetNameInfo(X509NameType.SimpleName,false);
            } catch(System.Security.Cryptography.CryptographicException) { }
            return s;
        }
    }
}
