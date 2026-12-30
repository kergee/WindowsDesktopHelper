using System;
using System.IO;
using System.Linq;
using System.Runtime.InteropServices;
using System.Windows;
using Microsoft.Win32;

namespace Inspector {
    // Static Explorer verbs for a single selected file or directory. No shell DLL,
    // elevation, background service, PowerShell or implicit destructive operation.
    internal sealed class ExplorerMenu {
        internal const string Caption="使用桌面排障助手解锁";
        internal const string Verb="DesktopHelper.Unlock.84EB7331";
        const string Tag="DesktopHelperOwner";
        const string Id="{84EB7331-BC64-48EC-A01B-B6BF39F8785A}";
        internal static readonly string[] Locations={@"*\shell\"+Verb,@"Directory\shell\"+Verb};
        internal enum State { Absent,Installed,Repair,Foreign }
        readonly RegistryKey root;
        readonly string exe;
        internal ExplorerMenu(RegistryKey classes,string file) {root=classes;exe=file;}
        string Command {get {return "\""+exe+"\" \"%1\"";}}
        string Icon {get {return "\""+exe+"\",0";}}
        static bool Owned(RegistryKey key) {
            if((string)key.GetValue(Tag)!=Id || key.GetSubKeyNames().Any(n=>n!="command")) return false;
            var known=new[]{Tag,"MUIVerb","Icon","MultiSelectModel","NeverDefault"};
            if(key.GetValueNames().Except(known,StringComparer.OrdinalIgnoreCase).Any()) return false;
            using(var cmd=key.OpenSubKey("command"))
                return cmd==null || (cmd.SubKeyCount==0 && cmd.GetValueNames().All(n=>n==""));
        }
        internal State Read() {
            int known=0,ready=0;
            foreach(var path in Locations) using(var key=root.OpenSubKey(path)) {
                if(key==null) continue;
                if(!Owned(key)) return State.Foreign;
                known++;
                using(var cmd=key.OpenSubKey("command")) {
                    if(cmd!=null && String.Equals(cmd.GetValue("") as string,Command,StringComparison.OrdinalIgnoreCase) &&
                       (string)key.GetValue("MUIVerb")==Caption && (string)key.GetValue("MultiSelectModel")=="Single" &&
                       key.GetValue("NeverDefault")!=null && (string)key.GetValue("Icon")==Icon) ready++;
                }
            }
            return known==0 ? State.Absent : ready==Locations.Length ? State.Installed : State.Repair;
        }
        internal void Set(bool enable) {
            if(Read()==State.Foreign) throw new IOException("同名菜单包含其他设置，已保留原样。");
            if(enable && (exe.StartsWith(@"\\") || exe.Contains("%") || !File.Exists(exe)))
                throw new IOException("请先把助手放在路径不含百分号的本地固定位置。");
            foreach(var path in Locations) {
                if(enable) {
                    using(var key=root.CreateSubKey(path)) {
                        if((key.SubKeyCount!=0 || key.ValueCount!=0) && !Owned(key)) throw new IOException("菜单已被修改，请重新检查。");
                        key.SetValue(Tag,Id);
                        key.SetValue("NeverDefault","");
                        key.SetValue("MultiSelectModel","Single");
                        key.SetValue("Icon",Icon);
                        key.SetValue("MUIVerb",Caption);
                        using(var cmd=key.CreateSubKey("command")) cmd.SetValue("",Command);
                    }
                } else {
                    using(var key=root.OpenSubKey(path,true)) {
                        if(key==null) continue;
                        if(!Owned(key)) throw new IOException("菜单已被修改，请重新检查。");
                        key.DeleteSubKey("command",false);
                    }
                    // Non-recursive deletion, only of the marked verb.
                    root.DeleteSubKey(path,false);
                }
            }
            if(Read()!=(enable?State.Installed:State.Absent)) throw new IOException("右键菜单未能完整更新，请重试。");
        }
        [DllImport("shell32.dll")] static extern void SHChangeNotify(uint id,uint flags,IntPtr first,IntPtr second);
        internal static State Current(bool? enable=null) {
            using(var key=Registry.CurrentUser.OpenSubKey(@"Software\Classes",enable.HasValue)) {
                if(key==null) throw new IOException("无法打开当前用户的菜单设置。");
                var menu=new ExplorerMenu(key,typeof(ExplorerMenu).Assembly.Location);
                if(enable.HasValue) {
                    try {menu.Set(enable.Value);}
                    finally {SHChangeNotify(0x08000000,0,IntPtr.Zero,IntPtr.Zero);}
                }
                return menu.Read();
            }
        }
    }
    internal sealed partial class InspectorApp {
        void MenuLabel() {
            try {
                var state=ExplorerMenu.Current();
                Btn("ShellMenu").Content=state==ExplorerMenu.State.Installed?"移除右键菜单…":
                    state==ExplorerMenu.State.Absent?"添加右键菜单…":"检查右键菜单…";
            } catch(Exception) {Btn("ShellMenu").Content="检查右键菜单…";}
        }
        void ToggleMenu() {
            if(!CanAccept()) return;
            try {
                var status=ExplorerMenu.Current();
                if(status==ExplorerMenu.State.Foreign) throw new IOException("同名菜单含有其他设置，本工具不会覆盖。");
                bool install=status!=ExplorerMenu.State.Installed;
                bool repair=status==ExplorerMenu.State.Repair;
                string title=repair?"更新资源管理器右键菜单":install?"添加右键菜单":"移除右键菜单";
                string body=install ? "为当前用户的文件和文件夹添加「"+ExplorerMenu.Caption+"」？\n\n"+
                    "右键选中一个目标，在“显示更多选项”中点击此项。只会打开助手并检测，不自动结束进程或删除文件。\n\n"+
                    "菜单将指向以下程序。移动程序前可在这里移除菜单。\n"+typeof(ExplorerMenu).Assembly.Location :
                    "从文件和文件夹的右键菜单中移除「"+ExplorerMenu.Caption+"」？其他菜单和文件保持原样。";
                if(repair) body+="\n\n已检测到旧路径或残留菜单。选“是”更新，选“否”移除，选“取消”保留原样。";
                var answer=MessageBox.Show(Form,body,title,repair?MessageBoxButton.YesNoCancel:MessageBoxButton.YesNo,
                    MessageBoxImage.Question,repair?MessageBoxResult.Cancel:MessageBoxResult.No);
                if(answer==MessageBoxResult.Cancel || (!repair && answer!=MessageBoxResult.Yes)) return;
                if(ExplorerMenu.Current()!=status) throw new IOException("右键菜单状态已改变，请重试。");
                install=install && answer==MessageBoxResult.Yes;
                ExplorerMenu.Current(install);
                FileNote(install?"已添加。右键单个文件或文件夹 → 显示更多选项 → "+ExplorerMenu.Caption+"。":"已从当前用户的右键菜单中移除助手。");
            } catch(Exception ex) {FileNote("右键菜单设置未完成。"+ex.Message);}
            finally {MenuLabel();}
        }
    }
}
