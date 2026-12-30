using System;
using System.IO;
using System.Diagnostics;
using System.Linq;
using System.Threading;
using System.Threading.Tasks;
using System.Windows;
using System.Windows.Controls;
using System.Windows.Media;
using System.Windows.Media.Imaging;
using System.Runtime.InteropServices;
using WF=System.Windows.Forms;
namespace Inspector {
    internal sealed class Demo : WF.Form {
        protected override bool ShowWithoutActivation {get{return true;}}
        internal Demo(string signal) {
            Text="临时占用示例";
            StartPosition=WF.FormStartPosition.Manual;Left=-16000;Top=-16000;Width=200;Height=120;
            var timer=new WF.Timer {Interval=45000};
            timer.Tick+=delegate {Close();};
            Shown+=delegate {File.WriteAllText(signal,"ok");timer.Start();};
        }
    }
    internal static class Checks {
        static int n;
        static string root=Path.Combine(Path.GetTempPath(),"WinInspectQA-"+Guid.NewGuid().ToString("N"));
        static string exe=typeof(Checks).Assembly.Location;
        static string Out(string file) {return Path.Combine(Path.GetDirectoryName(exe),file);}
        static string Temp(string part) {return Path.Combine(root,part);}
        static void Assert(bool yes,string title) {
            if(!yes) throw new Exception("FAIL "+title); Console.WriteLine("PASS "+(++n)+" "+title);
        }
        static void Reject(Action test,string title) {
            try {test();} catch(IOException) {Assert(true,title);return;}
            throw new Exception("Expected rejection: "+title);
        }
        static Scan Inspect(string path) {return Usage.Inspect(path,CancellationToken.None);}
        static async Task RecoverFixture(string original,bool directory) {
            if(Path.GetDirectoryName(original)!=root || File.Exists(original) || Directory.Exists(original))
                throw new IOException("Unsafe fixture path");
            dynamic shell=Activator.CreateInstance(Type.GetTypeFromProgID("Shell.Application"));
            dynamic bin=shell.NameSpace(10);
            string name=Path.GetFileName(original);
            foreach(dynamic item in bin.Items()) {
                string parent=Convert.ToString(item.ExtendedProperty("System.Recycle.DeletedFrom"));
                if(!String.Equals(parent,root,StringComparison.OrdinalIgnoreCase)) continue;
                string label=Convert.ToString(item.Name);
                if(label!=name && label!=Path.GetFileNameWithoutExtension(name)) continue;
                string location=Convert.ToString(item.Path);
                if(!location.StartsWith(Path.GetPathRoot(root)+@"$Recycle.Bin\",StringComparison.OrdinalIgnoreCase)) continue;
                string marker=directory ? Path.Combine(location,@"附件\演示文稿.pptx") : location;
                if(!File.Exists(marker) || File.ReadAllText(marker)!=(directory?"simulation":"roundtrip")) continue;
                Assert(true,"system recycle bin entry has original parent, name and expected contents");
                item.InvokeVerb("undelete");
                for(int i=0;i<160 && !(File.Exists(original)||Directory.Exists(original));i++) await Task.Delay(40);
                Assert((directory?Directory.Exists(original):File.Exists(original)) && !File.Exists(location) && !Directory.Exists(location),
                    "Windows shell restored fixture to original path");
                return;
            }
            throw new Exception("Recycle bin namespace did not show test entry "+original);
        }
        // Use example paths for public screenshots. Do not edit the actual path
        // textbox, the selected scan or the fixture's filesystem location.
        static string DemoPath(string s) {
            return s.Replace(root,@"C:\演示资料").Replace(Path.GetDirectoryName(exe),@"C:\演示工具");
        }
        static void Render(Window w,string title) {
            var box=(TextBox)w.FindName("FilePath");
            var host=(Grid)box.Parent;
            var overlay=new TextBlock {Text=DemoPath(box.Text),VerticalAlignment=VerticalAlignment.Center,
                TextTrimming=TextTrimming.CharacterEllipsis};
            var saved=new System.Collections.Generic.Dictionary<TextBlock,string>();
            foreach(string id in new[]{"ReviewPath","BatchPath"}) {
                var b=(TextBlock)w.FindName(id);
                saved.Add(b,b.Text);
            }
            foreach(var row in ((StackPanel)w.FindName("WinRows")).Children.OfType<DockPanel>()) {
                foreach(var block in row.Children.OfType<TextBlock>()) saved.Add(block,block.Text);
            }
            foreach(var entry in ((StackPanel)w.FindName("Holders")).Children.OfType<Border>()) {
                var card=entry.Child as StackPanel;
                if(card==null) continue;
                foreach(var group in card.Children.OfType<Expander>()) {
                    var details=group.Content as StackPanel;
                    if(details==null) continue;
                    foreach(var block in details.Children.OfType<TextBlock>()) saved[block]=block.Text;
                }
            }
            try {
                foreach(var pair in saved) pair.Key.Text=DemoPath(pair.Value);
                box.Visibility=Visibility.Hidden;host.Children.Add(overlay);
                Capture(w,title);
            } finally {
                host.Children.Remove(overlay);box.Visibility=Visibility.Visible;
                foreach(var pair in saved) pair.Key.Text=pair.Value;
            }
        }
        static void Capture(Window w,string title) {
            w.UpdateLayout();
            var pane=(FrameworkElement)w.Content;var size=pane.RenderSize;
            double width=size.Width+32,height=size.Height+26;
            var bitmap=new RenderTargetBitmap((int)Math.Ceiling(width*1.35),(int)Math.Ceiling(height*1.35),129.6,129.6,PixelFormats.Pbgra32);
            var visual=new DrawingVisual();
            using(var dc=visual.RenderOpen()) {
                dc.DrawRectangle(w.Background,null,new Rect(0,0,width,height));
                dc.DrawRectangle(new VisualBrush(pane),null,new Rect(16,14,size.Width,size.Height));
            }
            bitmap.Render(visual);
            var png=new PngBitmapEncoder();png.Frames.Add(BitmapFrame.Create(bitmap));
            using(var f=File.Create(Out(title+".png"))) png.Save(f);
        }
        static Process Start(string file,bool shared=false,bool denyWrite=false) {
            string signal=Temp(Guid.NewGuid().ToString("N")+".ready");
            var p=Process.Start(new ProcessStartInfo(exe,(denyWrite?"--denyWrite":shared?"--shared":"--fixture")+" \""+file+"\" \""+signal+"\""){
                UseShellExecute=false,WindowStyle=ProcessWindowStyle.Hidden,CreateNoWindow=true,WorkingDirectory=root});
            for(int i=0;i<130 && !File.Exists(signal) && !p.HasExited;i++) Thread.Sleep(30);
            if(!File.Exists(signal)) {Stop(p);throw new Exception("Fixture failed");}
            return p;
        }
        static void Stop(Process p) {
            if(p==null) return;
            if(!p.HasExited) {p.Kill();p.WaitForExit(2000);}p.Dispose();
        }
        static Button ButtonOf(Window w,string key){return (Button)w.FindName(key);}
        static void Click(Window w,string key){ButtonOf(w,key).RaiseEvent(new RoutedEventArgs(Button.ClickEvent));}
        static async Task Test(InspectorApp a) {
            Window w=a.Form;
            Directory.CreateDirectory(root);
            string folder=Directory.CreateDirectory(Temp("项目资料")).FullName;
            string sub=Directory.CreateDirectory(Path.Combine(folder,"附件")).FullName;
            string key=Path.Combine(sub,"演示文稿.pptx"), second=Path.Combine(folder,"数据.csv");
            File.WriteAllText(key,"simulation");File.WriteAllText(second,"a,b,c");
            File.SetAttributes(second,FileAttributes.ReadOnly);
            var box=(TextBox)w.FindName("FilePath");
            Render(w,"empty");
            Assert(((DockPanel)w.FindName("FileArea")).IsVisible && !((DockPanel)w.FindName("WindowArea")).IsVisible,"separate file workspace");
            Reject(delegate {Inspect(Path.GetPathRoot(root));},"disk root blocked");
            Reject(delegate {Inspect(@"\\host\share\file");},"network path blocked");
            Reject(delegate {Inspect(Path.Combine(folder,".."));},"dot segment blocked");
            Assert(Usage.Protect(Environment.SystemDirectory)!=null && Usage.Protect(Environment.GetFolderPath(Environment.SpecialFolder.UserProfile))!=null,"OS and profile paths protected");
            if(Directory.Exists(Out("LinkCase"))) {
                var linked=Inspect(Out("LinkCase"));
                Assert(!linked.Ready && linked.Missed==1 && linked.Files==0,"junction child skipped without traversal");
                Reject(delegate {Inspect(Out(@"LinkCase\Alias"));},"direct junction blocked");
                Reject(delegate {Usage.RemovePermanently(linked);},"junction parent removal blocked");
            }
            var initial=Inspect(folder);
            Assert(initial.Ready && initial.Files==2 && initial.Dirs==2 && initial.ReadOnly==1 && initial.Bytes==15,"counts, size, readonly, Unicode");
            using(var d=LocalIO.Open(sub,1,3)) {
                var occupied=Inspect(folder);
                Assert(!d.IsInvalid && occupied.Blocked>0 && occupied.People.ContainsKey(Native.OwnPid) &&
                    occupied.People[Native.OwnPid].Items.Any(x=>x.Path==sub),"folder handle itself detected");
                Assert(!OwnerAction.Candidate(occupied.People[Native.OwnPid]),"refuse self termination");
            }
            using(var read=new FileStream(key,FileMode.Open,FileAccess.Read,FileShare.ReadWrite|FileShare.Delete)) {
                var open=Inspect(folder);
                Assert(open.People.ContainsKey(Native.OwnPid) && open.Blocked==0,"open file sharing deletion distinguished");
            }
            var cancel=new CancellationTokenSource();cancel.Cancel();
            bool wasCancelled=false;
            try {Usage.Inspect(folder,cancel.Token);} catch(OperationCanceledException){wasCancelled=true;}
            Assert(wasCancelled,"cancel scan");cancel.Dispose();
            Process first=null,other=null;
            try {
                first=Start(key);other=Start(key);
                using(var f=File.Open(second,FileMode.Open,FileAccess.Read,FileShare.Read)) {
                    box.Text=folder;await a.Detect();
                    var result=a.Snapshot;
                    Assert(result.People.ContainsKey(first.Id) && result.People.ContainsKey(other.Id) && result.People.ContainsKey(Native.OwnPid) && result.Blocked==2,"multiple processes, two distinct conflicted paths");
                    Assert(result.People[first.Id].Items.First().Path==key && result.People[first.Id].Start>0,"direct holder and precise child path");
                    Assert(ButtonOf(w,"Review").IsEnabled && !result.Ready,"blocked item can enter resolution, no direct delete");
                    Click(w,"Review");
                    Assert(((DockPanel)w.FindName("BatchPage")).IsVisible && !ButtonOf(w,"Commit").IsVisible,"locks route to owner selection");
                    Assert(Options(w).Count(c=>c.IsEnabled)==2 && Options(w).Any(c=>!c.IsEnabled && ((Holder)c.Tag).Pid==Native.OwnPid),"probe itself excluded");
                    Click(w,"BackBatch");
                    Assert(InspectorApp.UsageReport(result).Contains(first.Id.ToString()) && InspectorApp.UsageReport(result).Contains(key),"export includes PID and full path");
                    Reject(delegate {Usage.RemovePermanently(result);},"no deletion while locked");
                    Render(w,"in-use");
                    w.Width=600;w.Height=540;Render(w,"compact");w.Width=680;w.Height=762;
                    Assert(File.Exists(key) && File.Exists(second),"conflict preserved tree");
                }
                var locked=Inspect(folder);
                var old=locked.People[first.Id];
                Assert(old.Blocking && OwnerAction.Candidate(old),"ordinary application eligibility");
                Console.WriteLine("Fixture main window "+first.MainWindowHandle);
                Console.WriteLine(await Task.Run(delegate{return OwnerAction.Act(locked,old,false);}));
                Assert(first.WaitForExit(2600) && !other.HasExited,"normal close only selected test process");
                Reject(delegate {OwnerAction.Act(locked,old,true);},"stale process action rejected");
                var again=Inspect(folder);
                Assert(!again.People.ContainsKey(first.Id) && again.People.ContainsKey(other.Id) && !again.Ready,"different holder still blocks");
                Console.WriteLine(await Task.Run(delegate{return OwnerAction.Act(again,again.People[other.Id],true);}));
                Assert(other.WaitForExit(2000) && File.Exists(key),"force end fixture only; never deletes");
            } finally {Stop(first);Stop(other);}
            await a.Detect();
            Assert(a.Snapshot.Ready && ButtonOf(w,"Review").IsEnabled,"release followed by clean scan");
            Click(w,"Review");
            var confirm=(TextBox)w.FindName("ConfirmName");
            var option=(CheckBox)w.FindName("BypassBin");
            Assert(option.IsChecked==false && (string)ButtonOf(w,"Commit").Content=="移入回收站","recycle is default");
            confirm.Text="错误";
            Assert(!ButtonOf(w,"Commit").IsEnabled && box.IsReadOnly,"wrong confirmation rejected");
            confirm.Text=Path.GetFileName(folder);
            Assert(ButtonOf(w,"Commit").IsEnabled && !ButtonOf(w,"Scan").IsEnabled,"exact name confirmation");
            Render(w,"recycle");
            option.IsChecked=true;
            Assert(confirm.Text=="" && !ButtonOf(w,"Commit").IsEnabled && (string)ButtonOf(w,"Commit").Content=="确认永久删除","switching to permanent resets confirmation");
            confirm.Text=Path.GetFileName(folder);
            Render(w,"permanent");
            option.IsChecked=false;
            Assert(confirm.Text=="" && !ButtonOf(w,"Commit").IsEnabled,"switching back clears confirmation");
            option.IsChecked=true;
            Click(w,"CancelReview");
            Assert(!box.IsReadOnly && File.Exists(key) && !ButtonOf(w,"Commit").IsEnabled && option.IsChecked==false,"cancel returns without delete and resets checkbox");
            Click(w,"Review");
            Assert(option.IsChecked==false && !ButtonOf(w,"Commit").IsEnabled,"next review always defaults to recycle");
            confirm.Text=Path.GetFileName(folder);Click(w,"Commit");
            for(int i=0;i<300 && box.IsReadOnly;i++) await Task.Delay(30);
            Console.WriteLine(((TextBlock)w.FindName("EmptyTitle")).Text+" "+((TextBlock)w.FindName("EmptyText")).Text);
            Assert(!Directory.Exists(folder) && ((TextBlock)w.FindName("EmptyTitle")).Text=="已移入回收站","real recycle of nested folder from UI");
            await RecoverFixture(folder,true);
            Assert(File.ReadAllText(key)=="simulation" && File.ReadAllText(second)=="a,b,c" &&
                (File.GetAttributes(second)&FileAttributes.ReadOnly)!=0,"restored file contents, structure and readonly attribute");
            string single=Temp("回收站测试.txt");
            File.WriteAllText(single,"roundtrip");
            var filePlan=Inspect(single);
            Reject(delegate {Recycle.Move(filePlan,Guid.Empty);},"unavailable recycle destination rejected");
            Assert(File.ReadAllText(single)=="roundtrip","no permanent fallback");
            int number=await Recycle.MoveAsync(filePlan);
            Assert(number==1 && !File.Exists(single),"single file sent to bin");
            await RecoverFixture(single,false);
            Assert(File.ReadAllText(single)=="roundtrip","single file restored intact");
            await a.Detect();
            string inserted=Path.Combine(folder,"added.txt");
            File.WriteAllText(inserted,"new");
            Reject(delegate {Recycle.Move(a.Snapshot,Guid.Empty);},"changed tree rejected on recycle path");
            Reject(delegate {Usage.RemovePermanently(a.Snapshot);},"new file after scan stops delete");
            Assert(File.Exists(key) && File.Exists(second) && File.Exists(inserted),"preflight prevents partial removal");
            var before=Inspect(inserted);
            File.Move(inserted,Temp("earlier.txt"));File.WriteAllText(inserted,"new");
            Reject(delegate {Usage.RemovePermanently(before);},"same path replacement rejected");
            var plan=Inspect(folder);
            using(var f=File.Open(key,FileMode.Open,FileAccess.Read,FileShare.ReadWrite|FileShare.Delete)) {
                Reject(delegate {Usage.RemovePermanently(plan);},"new sharing holder after approval stops delete");
            }
            using(var f=File.Open(key,FileMode.Open,FileAccess.Read,FileShare.None)) {
                Reject(delegate {Usage.RemovePermanently(plan);},"new exclusive lock after approval stops delete");
            }
            Assert(Usage.RemovePermanently(Inspect(inserted))==1 && !File.Exists(inserted),"single file removal");
            await a.Detect();Click(w,"Review");option.IsChecked=true;confirm.Text=Path.GetFileName(folder);Click(w,"Commit");
            for(int i=0;i<200 && box.IsReadOnly;i++) await Task.Delay(30);
            Assert(!Directory.Exists(folder) && a.Snapshot==null && !box.IsReadOnly,"confirmed deletion with nested readonly file");
            Assert(option.IsChecked==false && ((TextBlock)w.FindName("EmptyTitle")).Text=="已永久删除","permanent mode is one-time");
            Assert(File.Exists(Temp("earlier.txt")),"sibling untouched");
            var sample=Directory.CreateDirectory(Temp("占用验证")).FullName;
            string item=Path.Combine(sample,"演示.txt");File.WriteAllText(item,"demo");
            using(var f=File.Open(item,FileMode.Open,FileAccess.Read,FileShare.None)) {
                var probe=Inspect(item);
                Assert(probe.Blocked==1 && probe.People.ContainsKey(Native.OwnPid),"exclusive file lock");
            }
            box.Text=sample;await a.Detect();box.Text=item;
            Assert(a.Snapshot==null && !ButtonOf(w,"Review").IsEnabled,"edited path invalidates prior scan");
            ((RadioButton)w.FindName("WindowMode")).IsChecked=true;
            Assert(((DockPanel)w.FindName("WindowArea")).IsVisible && !((DockPanel)w.FindName("FileArea")).IsVisible,"switch back to window mode");
            ((RadioButton)w.FindName("FileMode")).IsChecked=true;
            Assert(box.Text==item,"file path retained on tab switch");
            Assert(Inspect(item).Ready,"unlocked single item");
            var demo=Start(item);
            try {
                var win=Target.From(demo.MainWindowHandle,null);
                Assert(win!=null && win.Pid==demo.Id,"window owner in new build");
                ((RadioButton)w.FindName("WindowMode")).IsChecked=true;
                a.Choose(win);
                for(int tries=0;tries<60 && !a.Report().Contains("未找到嵌入签名");tries++) await Task.Delay(60);
                Assert(a.Report().Contains(win.Title) && a.Report().Contains(win.Info),"window details loaded");
                Render(w,"window");
                await DisplayTests(a,win);
                ((RadioButton)w.FindName("FileMode")).IsChecked=true;
                await a.Detect();
                Assert(a.Snapshot.People.ContainsKey(win.Pid),"holder matches window PID");
            } finally {Stop(demo);}
            await BatchTests(a);
            MenuTests();
            await UnlockTests(a);
        }
        static void MenuTests() {
            // Test the real registry code under a unique, non-Classes key. No Explorer
            // settings or file associations are changed by this check.
            var parent=Microsoft.Win32.Registry.CurrentUser;
            string scratch=@"Software\DesktopHelper.QA."+Guid.NewGuid().ToString("N");
            using(var key=parent.CreateSubKey(scratch)) {
                try {
                    var menu=new ExplorerMenu(key,exe);
                    Assert(menu.Read()==ExplorerMenu.State.Absent && key.SubKeyCount==0,"reading shell settings makes no changes");
                    menu.Set(true);menu.Set(true);
                    Assert(menu.Read()==ExplorerMenu.State.Installed,"both Explorer commands installed once");
                    foreach(var path in ExplorerMenu.Locations) {
                        using(var item=key.OpenSubKey(path))
                        using(var command=item.OpenSubKey("command"))
                            Assert((string)item.GetValue("MUIVerb")==ExplorerMenu.Caption &&
                                (string)item.GetValue("MultiSelectModel")=="Single" && item.GetValue("NeverDefault")!=null &&
                                (string)command.GetValue("")=="\""+exe+"\" \"%1\"","only quoted executable and one path in "+path);
                    }
                    using(var cmd=key.OpenSubKey(ExplorerMenu.Locations[0]+@"\command",true)) cmd.SetValue("","moved");
                    Assert(menu.Read()==ExplorerMenu.State.Repair,"moved executable is detectable");
                    menu.Set(true);
                    Assert(menu.Read()==ExplorerMenu.State.Installed,"repair both menu paths");
                    menu.Set(false);
                    Assert(menu.Read()==ExplorerMenu.State.Absent,"remove both menu entries");
                    using(var foreign=key.CreateSubKey(ExplorerMenu.Locations[1])) foreign.SetValue("Other","untouched");
                    Reject(delegate {menu.Set(true);},"do not overwrite foreign menu");
                    Reject(delegate {menu.Set(false);},"do not remove foreign menu");
                    using(var foreign=key.OpenSubKey(ExplorerMenu.Locations[1]))
                        Assert((string)foreign.GetValue("Other")=="untouched","foreign settings unchanged");
                } finally {parent.DeleteSubKeyTree(scratch);}
            }
        }
        static async Task UnlockTests(InspectorApp a) {
            var w=a.Form;
            string dir=Directory.CreateDirectory(Temp("解锁演示 & 测试")).FullName;
            string file=Path.Combine(dir,"工作记录 1.txt");
            string other=Path.Combine(dir,"参考资料.txt");
            File.WriteAllText(file,"original"); File.WriteAllText(other,"unrelated");
            var box=(TextBox)w.FindName("FilePath");
            var jobs=new System.Collections.Generic.List<Process>();
            try {
                var allow=Start(other,true);jobs.Add(allow);
                var blocker=Start(file);jobs.Add(blocker);
                box.Text=dir;await a.Detect();
                Assert(ButtonOf(w,"ShellMenu").IsVisible && ButtonOf(w,"Unlock").IsVisible && ButtonOf(w,"Unlock").IsEnabled &&
                    a.Snapshot.Blocked==1 && a.Snapshot.People.Count==2,"normal open and locked item differentiated");
                Render(w,"locked");
                Click(w,"Unlock");
                Assert(Options(w).Length==1 && ((Holder)Options(w)[0].Tag).Pid==blocker.Id && ButtonOf(w,"CloseSelected").IsVisible,
                    "unlock review only shows conflict owners with a normal close option");
                Render(w,"unlock");
                Click(w,"BackBatch");
                Assert(!blocker.HasExited && !allow.HasExited && File.Exists(file),"back cancels unlock");
                Click(w,"Unlock");Click(w,"CloseSelected");await WaitForScan(w);
                Assert(blocker.WaitForExit(1500) && !allow.HasExited && a.Snapshot.Ready && !ButtonOf(w,"Commit").IsVisible &&
                    File.ReadAllText(file)=="original","normal close keeps files, no deletion transition");
                Assert(!ButtonOf(w,"Unlock").IsVisible && ButtonOf(w,"Batch").IsVisible,"no force unlock when only nonblocking opens remain");
                var next=Start(file);jobs.Add(next);
                await a.Detect();
                Click(w,"Unlock");
                Assert(Options(w).Length==1 && ((Holder)Options(w)[0].Tag).Pid==next.Id,"only test blocker selected");
                Click(w,"RunBatch");await WaitForScan(w);
                Assert(next.HasExited && !allow.HasExited && a.Snapshot.Ready && !ButtonOf(w,"Commit").IsVisible &&
                    File.ReadAllText(file)=="original" && File.ReadAllText(other)=="unrelated","forced unlock preserves both files and unrelated program");
                var moved=Path.Combine(dir,"重命名成功.txt");
                File.Move(file,moved);
                Assert(File.ReadAllText(moved)=="original","renaming after unlock succeeds");
                File.Move(moved,file);
                Render(w,"unlocked");
                var shared=Start(file,true);jobs.Add(shared);
                var same=Start(file);jobs.Add(same);
                box.Text=file;await a.Detect();
                var snapshot=a.Snapshot;
                Assert(snapshot.People.Count==2 && snapshot.Blocked==1 && snapshot.People.ContainsKey(shared.Id) &&
                    snapshot.People.ContainsKey(same.Id),"two processes on one locked path");
                await Task.Run(delegate {OwnerAction.EndSelected(snapshot,new[]{snapshot.People[same.Id],snapshot.People[shared.Id]},OwnerAction.Scope.Unlock);});
                Assert(same.HasExited && !shared.HasExited && File.ReadAllText(file)=="original","skip later same-path process after conflict clears");
                await a.WatchLocks();await WaitForScan(w);
                Assert(a.Snapshot.Ready && a.Snapshot.People.Count==1 && a.Snapshot.People.ContainsKey(shared.Id),"automatic refresh after an external process exit");
                using(var stream=File.Open(file,FileMode.Open,FileAccess.Read,FileShare.Read)) {
                    await a.Detect();
                    Click(w,"Unlock");
                    Assert(Options(w).Any(x=>((Holder)x.Tag).Pid==Native.OwnPid && !x.IsEnabled),"self excluded from unlock");
                }
                var before=a.Snapshot;
                await a.WatchLocks();
                Assert(a.Snapshot==before && ButtonOf(w,"RunBatch").IsVisible,"watcher never replaces an active selection");
                Click(w,"BackBatch");
                for(int i=0;i<120 && (a.Snapshot==null || a.Snapshot==before);i++) await Task.Delay(50);
                Assert(a.Snapshot!=null && a.Snapshot.Ready && !shared.HasExited && File.ReadAllText(file)=="original","timer detects released lock even while holder is alive");
                var hidden=Background(dir,false);jobs.Add(hidden);await Task.Delay(250);
                box.Text=dir;await a.Detect();Click(w,"Unlock");
                Assert(!ButtonOf(w,"CloseSelected").IsVisible && Options(w).Length==1 &&
                    ((Holder)Options(w)[0].Tag).Pid==hidden.Id,"background-only conflict has no normal close button");
                Click(w,"RunBatch");await WaitForScan(w);
                Assert(hidden.HasExited && !allow.HasExited && !shared.HasExited && a.Snapshot.Ready && Directory.Exists(dir) &&
                    File.ReadAllText(file)=="original" && !ButtonOf(w,"Commit").IsVisible,"directory unlock keeps the folder and files intact");
                var edit=Path.Combine(dir,"编辑受限.txt");
                File.WriteAllText(edit,"not modified");
                var writer=Start(edit,false,true);jobs.Add(writer);
                box.Text=edit;await a.Detect();
                Assert(a.Snapshot.Blocked==0 && a.Snapshot.WriteOnlyConflicts==1 && a.Snapshot.Ready &&
                    ButtonOf(w,"Unlock").IsVisible && InspectorApp.UsageReport(a.Snapshot).Contains("写入冲突"),
                    "write sharing violation detected independently of deletion");
                Click(w,"Review");
                Assert(!ButtonOf(w,"RunBatch").IsVisible && ButtonOf(w,"Commit").IsVisible && !writer.HasExited,
                    "deletion review does not target write-only holder");
                Click(w,"CancelReview");Click(w,"Unlock");
                Assert(Options(w).Length==1 && ((Holder)Options(w)[0].Tag).Pid==writer.Id,"select only the write blocker");
                Click(w,"RunBatch");await WaitForScan(w);
                Assert(writer.HasExited && a.Snapshot.Conflicts==0 && File.ReadAllText(edit)=="not modified" &&
                    !ButtonOf(w,"Commit").IsVisible,"write-only unlock keeps contents intact");
                using(var test=File.Open(edit,FileMode.Open,FileAccess.Write,FileShare.ReadWrite|FileShare.Delete))
                    Assert(test.CanWrite,"file can be opened for editing");
            } finally {foreach(var p in jobs) Stop(p);}
        }
        static async Task DisplayTests(InspectorApp a,Target win) {
            var w=a.Form;
            var h=win.Root;
            var start=WindowChanges.Layer.Read(h);
            ((RadioButton)w.FindName("ActTab")).IsChecked=true;
            var slider=(Slider)w.FindName("OpacitySlider");
            var illustration=(Border)w.FindName("PreviewWindow");
            var state=(TextBlock)w.FindName("Percent");
            for(int i=0;i<150 && !slider.IsEnabled;i++) await Task.Delay(20);
            Assert(w.Title=="Windows 桌面排障助手 3.4.1" && ((FrameworkElement)w.FindName("ActView")).IsVisible,"new title and window settings view");
            Assert(slider.IsEnabled && start.Percent==100 && slider.Value==100 && !ButtonOf(w,"SetOpacity").IsEnabled && !WindowChanges.Pinned(h),"untouched target starts opaque with no pending change");
            Render(w,"opaque");
            slider.Value=35;
            Assert(Math.Abs(illustration.Opacity-0.35)<0.001 && WindowChanges.Layer.Read(h).Same(start),"lower endpoint previews without changing the target");
            slider.Value=70;
            Assert(illustration.Opacity==0.7 && state.Text=="预览 70%" && ButtonOf(w,"SetOpacity").IsEnabled &&
                ((TextBlock)w.FindName("LayerNote")).Text.Contains("100%") && WindowChanges.Layer.Read(h).Same(start),"preview distinguishes proposed value from actual opacity");
            Render(w,"preview");
            w.Width=600;w.Height=540;Render(w,"preview-small");
            Assert(((ScrollViewer)w.FindName("Scroll")).ScrollableHeight>0 && ButtonOf(w,"SetOpacity").ActualWidth>100,"compact window can scroll to all settings");
            w.Width=680;w.Height=762;
            Click(w,"Pin");
            for(int i=0;i<300 && !slider.IsEnabled;i++) await Task.Delay(20);
            Console.WriteLine("pin={0}, self={1}, slider={2}, layer={3}, status={4}",WindowChanges.Pinned(h),w.Topmost,slider.Value,WindowChanges.Layer.Read(h).Same(start),((TextBlock)w.FindName("Status")).Text);
            Assert(WindowChanges.Pinned(h) && !w.Topmost && slider.Value==70 && WindowChanges.Layer.Read(h).Same(start),"pin affects only the fixture, keeps preview pending");
            Click(w,"SetOpacity");
            for(int i=0;i<150 && !slider.IsEnabled;i++) await Task.Delay(20);
            Assert(WindowChanges.Layer.Read(h).Percent==70 && !ButtonOf(w,"SetOpacity").IsEnabled && state.Text=="当前 70%" &&
                ButtonOf(w,"Undo").IsEnabled && w.Opacity==1,"explicit apply affects only selected fixture");
            Render(w,"applied");
            Click(w,"Undo");
            for(int i=0;i<150 && !slider.IsEnabled;i++) await Task.Delay(20);
            Assert(!WindowChanges.Pinned(h) && WindowChanges.Layer.Read(h).Same(start) && slider.Value==100 &&
                !ButtonOf(w,"Undo").IsEnabled,"restore resets pin, actual opacity and preview");
            var session=new WindowChanges();
            await Task.Run(delegate {session.Apply(win,65);});
            Assert(WindowChanges.Layer.Read(h).Percent==65,"independent session changes actual target");
            await Task.Run(delegate {session.Finish();});
            Assert(WindowChanges.Layer.Read(h).Same(start),"normal session exit restores actual opacity");
            var first=new WindowChanges();
            var second=new WindowChanges();
            await Task.Run(delegate {first.Apply(win,85);second.Apply(win,50);first.Finish();});
            Assert(WindowChanges.Layer.Read(h).Percent==50,"exit keeps the application's later change");
            await Task.Run(delegate {second.Finish();});
            Assert(WindowChanges.Layer.Read(h).Percent==85,"restore respects an initially translucent window");
        }
        static CheckBox[] Options(Window w) {
            return ((StackPanel)w.FindName("OwnerChoices")).Children.OfType<Border>()
                .Select(x=>(CheckBox)((StackPanel)x.Child).Children[0]).ToArray();
        }
        static Process Background(string path,bool shell) {
            var info=new ProcessStartInfo(shell ? Path.Combine(Environment.SystemDirectory,"cmd.exe") : exe,shell ? "/D /Q" : "--background") {
                UseShellExecute=false,CreateNoWindow=true,WindowStyle=ProcessWindowStyle.Hidden,
                WorkingDirectory=path,RedirectStandardInput=true,RedirectStandardOutput=true,RedirectStandardError=true};
            return Process.Start(info);
        }
        static async Task WaitForScan(Window w) {
            for(int i=0;i<500 && (((ProgressBar)w.FindName("Progress")).Visibility==Visibility.Visible);i++) await Task.Delay(40);
        }
        static async Task BatchTests(InspectorApp a) {
            var w=a.Form;
            string target=Directory.CreateDirectory(Temp("批量占用测试")).FullName;
            string nested=Directory.CreateDirectory(Path.Combine(target,"附件")).FullName;
            string file=Path.Combine(nested,"演示文稿.pptx");
            File.WriteAllText(file,"simulation");
            var jobs=new System.Collections.Generic.List<Process>();
            var box=(TextBox)w.FindName("FilePath");
            try {
                for(int i=0;i<7;i++) jobs.Add(Background(target,i<2));
                await Task.Delay(300);
                box.Text=target;await a.Detect();
                var r=a.Snapshot;
                Console.WriteLine(r.People.Count+" / "+r.Blocked+"    "+String.Join(" ",r.People.Values.Select(p=>p.Name+" "+p.Restriction)));
                Assert(r.People.Count==7 && r.Blocked==1 && r.People.Keys.All(id=>jobs.Any(p=>p.Id==id)),"7 processes hold just the directory");
                Assert(r.People.Values.Count(p=>p.Exe=="cmd.exe" && !p.HasWindow && OwnerAction.Candidate(p))==2,"two headless Windows cmd owners eligible");
                Assert(r.People.Values.All(p=>!p.HasWindow && OwnerAction.Candidate(p)),"all seven own background workers eligible");
                Assert(ButtonOf(w,"Batch").IsEnabled && ButtonOf(w,"Review").IsEnabled,"both requested buttons enabled");
                Render(w,"seven");
                Click(w,"Batch");
                var options=Options(w);
                Assert(options.Length==7 && options.All(c=>c.IsChecked==true),"batch opens preselected list");
                var all=(CheckBox)w.FindName("AllOwners");all.IsChecked=false;all.RaiseEvent(new RoutedEventArgs(Button.ClickEvent));
                Assert(!ButtonOf(w,"RunBatch").IsEnabled && options.All(c=>c.IsChecked==false),"deselect all disables action");
                all.IsChecked=true;all.RaiseEvent(new RoutedEventArgs(Button.ClickEvent));
                Assert(ButtonOf(w,"RunBatch").IsEnabled && options.All(c=>c.IsChecked==true),"select all");
                Click(w,"BackBatch");
                Assert(jobs.All(p=>!p.HasExited) && File.Exists(file),"cancelling leaves processes and content untouched");
                Click(w,"Review");Render(w,"release");
                w.Width=600;w.Height=540;Render(w,"compact-release");w.Width=680;w.Height=762;
                Assert(!ButtonOf(w,"Commit").IsVisible && Options(w).Length==7,"force delete starts by reviewing seven holders");
                Click(w,"CheckAgain");await WaitForScan(w);
                Assert(a.Snapshot.Blocked==1 && jobs.All(p=>!p.HasExited),"rescan-only never terminates");
                Click(w,"Batch");
                options=Options(w);
                var keep=options.Single(c=>((Holder)c.Tag).Pid==jobs[0].Id);
                keep.IsChecked=false;keep.RaiseEvent(new RoutedEventArgs(Button.ClickEvent));
                Assert(options.Count(c=>c.IsChecked==true)==6 && options.All(c=>jobs.Any(p=>p.Id==((Holder)c.Tag).Pid)),"six selected, one excluded");
                jobs.Add(Background(target,false));await Task.Delay(200);
                Click(w,"RunBatch");await WaitForScan(w);
                Console.WriteLine(((TextBlock)w.FindName("FileStatus")).Text);
                Assert(!jobs[0].HasExited && !jobs[7].HasExited && jobs.Skip(1).Take(6).All(p=>p.HasExited),"only selected six ended; new PID and deselected cmd survived");
                Assert(a.Snapshot.People.Count==2 && !a.Snapshot.Ready && File.Exists(file),"manual termination did not delete or close new owner");
                Click(w,"Review");
                Assert(Options(w).Length==2 && Options(w).All(c=>jobs.Any(p=>p.Id==((Holder)c.Tag).Pid)),"force delete reviews remaining two");
                Click(w,"RunBatch");await WaitForScan(w);
                Assert(jobs.All(p=>p.HasExited) && a.Snapshot.Ready && ((DockPanel)w.FindName("ConfirmPage")).IsVisible,"successful unlock advances to separate delete confirmation");
                Assert(File.Exists(file) && !ButtonOf(w,"Commit").IsEnabled && ((CheckBox)w.FindName("BypassBin")).IsChecked==false,"no automatic delete and recycle default");
                ((TextBox)w.FindName("ConfirmName")).Text=Path.GetFileName(target);
                Click(w,"Commit");await WaitForScan(w);
                Assert(!Directory.Exists(target) && ((TextBlock)w.FindName("EmptyTitle")).Text=="已移入回收站","batch unlock and recycle");
                await RecoverFixture(target,true);
                Assert(File.ReadAllText(file)=="simulation","batch test data restored intact");
            } finally {foreach(var p in jobs) Stop(p);}
        }
        [STAThread] public static int Main(string[] args) {
            if(args.Length==1 && args[0]=="--background") {Thread.Sleep(60000);return 0;}
            if(args.Length==3 && (args[0]=="--fixture" || args[0]=="--shared" || args[0]=="--denyWrite")) {
                var share=args[0]=="--shared"?FileShare.ReadWrite|FileShare.Delete:
                    args[0]=="--denyWrite"?FileShare.Read|FileShare.Delete:FileShare.Read;
                using(var fs=File.Open(args[1],FileMode.Open,FileAccess.Read,share)) {
                    WF.Application.Run(new Demo(args[2]));
                }
                return 0;
            }
            int code=1;
            var app=new Application();var a=new InspectorApp();Window w=a.Form;
            w.ShowInTaskbar=false;w.ShowActivated=false;
            w.WindowStartupLocation=WindowStartupLocation.Manual;w.Left=-16000;w.Top=-16000;
            ((RadioButton)w.FindName("FileMode")).IsChecked=true;
            w.ContentRendered+=async delegate {
                if(w.Tag!=null) return;w.Tag="started";
                try {await Test(a);Console.WriteLine("TOTAL "+n);code=0;}
                catch(Exception ex){Console.WriteLine(ex);}
                finally {
                    if(code==0 && Directory.Exists(root) && Path.GetDirectoryName(root).Equals(Path.GetTempPath().TrimEnd('\\'),StringComparison.OrdinalIgnoreCase) &&
                        Path.GetFileName(root).StartsWith("WinInspectQA-")) {
                        try {var plan=Inspect(root);if(plan.Ready) Usage.RemovePermanently(plan);} catch(Exception) {}
                    }
                    w.Close();
                }
            };
            app.Run(w);return code;
        }
    }
}
