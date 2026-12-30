using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.IO;
using System.Reflection;
using System.Runtime.InteropServices;
using System.Threading.Tasks;
using System.Windows;
using System.Windows.Controls;
using System.Windows.Input;
using System.Windows.Interop;
using System.Windows.Markup;
using System.Windows.Media;
using System.Windows.Threading;

[assembly: AssemblyTitle("Windows 桌面排障助手")]
[assembly: AssemblyProduct("Windows 桌面排障助手")]
[assembly: AssemblyDescription("定位窗口所属进程、调整窗口显示、查找和解除文件占用")]
[assembly: AssemblyVersion("3.4.1.0")]
[assembly: AssemblyFileVersion("3.4.1.0")]

namespace Inspector
{
    internal sealed partial class InspectorApp
    {
        internal readonly Window Form;
        readonly WindowChanges changes=new WindowChanges();
        readonly DispatcherTimer heartbeat=new DispatcherTimer {Interval=TimeSpan.FromSeconds(2)};
        readonly DispatcherTimer preview=new DispatcherTimer {Interval=TimeSpan.FromMilliseconds(85)};
        readonly Dictionary<string,TextBlock> fields=new Dictionary<string,TextBlock>();
        readonly List<string> fieldOrder=new List<string>();
        readonly List<Target> windows=new List<Target>();
        readonly Dictionary<string,ImageSource> icons=new Dictionary<string,ImageSource>(StringComparer.OrdinalIgnoreCase);
        readonly Border pick;
        internal Target Current {get; private set;}
        internal Func<Target> PickTarget=Target.UnderPointer;
        bool dragging,busy,checking,closed,waiting;
        int generation,argGeneration;
        string health="";
        int? currentOpacity;
        Task<ElementInfo> elementRead;
        T Get<T>(string id) where T:class {return (T)Form.FindName(id);}
        TextBlock Text(string id) {return Get<TextBlock>(id);}
        Button Btn(string id) {return Get<Button>(id);}
        void Visible(string id,bool yes) {Get<FrameworkElement>(id).Visibility=yes ? Visibility.Visible : Visibility.Collapsed;}
        static Brush Ink(string code) {var b=(SolidColorBrush)new BrushConverter().ConvertFromString(code);b.Freeze();return b;}
        void Status(string s) {Text("Status").Text=s;Text("Status").ToolTip=s;}
        static void Set(TextBlock b,string s) {b.Text=String.IsNullOrWhiteSpace(s) ? "—" : s;b.ToolTip=b.Text;}
        void Put(string key,string s) {Set(fields[key],s);}
        void Section(string id,params string[] labels) {
            var stack=Get<StackPanel>(id);
            foreach(var label in labels) {
                var line=new DockPanel {Margin=new Thickness(0,3,0,3)};
                line.Children.Add(new TextBlock {Text=label,Width=98,Foreground=Ink("#536B84")});
                var value=new TextBlock {Text="—", TextWrapping=TextWrapping.Wrap,LineHeight=19};
                fields[label]=value;fieldOrder.Add(label);line.Children.Add(value);stack.Children.Add(line);
            }
        }
        internal InspectorApp() {
            using(var stream=Assembly.GetExecutingAssembly().GetManifestResourceStream("Main.xaml"))
                Form=(Window)XamlReader.Load(stream);
            Form.Height=Math.Min(Form.Height,SystemParameters.WorkArea.Height-22);
            Form.Width=Math.Min(Form.Width,SystemParameters.WorkArea.Width-12);
            pick=Get<Border>("Pick");
            InitFiles();
            Section("WinRows","程序路径","窗口句柄","窗口类名","窗口位置","窗口尺寸","窗口状态");
            Section("ElementRows","取点位置","控件类型","控件框架","命中句柄","命中类名","命中进程");
            Section("FileRows","程序文件","文件版本","公司信息","签名者","嵌入签名");
            Section("ProcRows","启动时间","父进程");
            Section("ChildRows","子进程");
            Get<CheckBox>("OnTop").Click+=delegate {Form.Topmost=Get<CheckBox>("OnTop").IsChecked==true;};
            Form.Closed+=delegate {closed=true; heartbeat.Stop();preview.Stop();changes.Finish();};
            Form.PreviewKeyDown+=delegate(object sender,KeyEventArgs e) {
                if(FilesActive) { FileKey(e);return; }
                if(e.Key==Key.Escape) {
                    if(dragging) StopDrag();
                    else if(Listing && Current!=null) Details();
                    else if(!Listing) ListWindows();
                    e.Handled=true;
                }
                if(e.Key==Key.F5) {Refresh();e.Handled=true;}
            };
            pick.MouseLeftButtonDown+=delegate(object sender,MouseButtonEventArgs e) {
                if(busy || waiting || !pick.CaptureMouse()) return;
                dragging=true;
                Mouse.OverrideCursor=Cursors.Cross;
                Text("Heading").Text="移到目标后松开鼠标";
                Text("Hint").Text="按 Esc 取消";
                preview.Start();e.Handled=true;
            };
            preview.Tick+=delegate {
                Target t=PickTarget();
                Text("Heading").Text=t==null ? "移到目标后松开鼠标" : t.Exe;
                Text("Hint").Text=t==null ? "按 Esc 取消" : "PID "+t.Pid+"   ·   "+t.Title;
            };
            pick.MouseLeftButtonUp+=delegate {
                if(!dragging) return;
                Target t=PickTarget();
                StopDrag();Choose(t);
            };
            pick.LostMouseCapture+=delegate {if(dragging) StopDrag();};
            Btn("Delay").Click+=async delegate {await Delayed();};
            Btn("Refresh").Click+=delegate {Refresh();};
            Btn("ToggleList").Click+=delegate {ListWindows();};
            Btn("Back").Click+=delegate {Details();};
            Get<TextBox>("Search").TextChanged+=delegate {Filter();};
            Get<TextBox>("Search").KeyDown+=delegate(object sender,KeyEventArgs e) {
                if(e.Key==Key.Enter && Get<StackPanel>("Items").Children.Count>0) {
                    Choose((Target)((Button)Get<StackPanel>("Items").Children[0]).Tag); e.Handled=true;
                }
            };
            foreach(string tab in new[]{"WinTab","ProcTab","ActTab"})
                Get<RadioButton>(tab).Checked+=delegate {ShowTab();};
            Btn("CopyId").Click+=delegate {if(Current!=null) Copy(Current.Pid.ToString());};
            Btn("CopyAll").Click+=delegate {if(Current!=null) Copy(Report());};
            Btn("Location").Click+=delegate {
                if(Current==null || !File.Exists(Current.Path)) {Status("文件已移动或无法访问");return;}
                Launch(Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.Windows),"explorer.exe"),
                    "/select,\""+Current.Path+"\"");
            };
            Btn("ShowArgs").Click+=async delegate {await Arguments();};
            Btn("Manager").Click+=delegate {
                Launch(Path.Combine(Environment.SystemDirectory,"control.exe"),"/name Microsoft.CredentialManager");
            };
            Btn("Pin").Click+=async delegate {await Change(null);};
            Btn("SetOpacity").Click+=async delegate {await Change((int)Get<Slider>("OpacitySlider").Value);};
            Btn("Undo").Click+=async delegate {await Change(0);};
            Get<Slider>("OpacitySlider").ValueChanged+=delegate {OpacityPreview();};
            heartbeat.Tick+=async delegate {
                if(!FilesActive && !Listing && !busy && !waiting && !dragging && !checking && Current!=null && Form.IsVisible && Form.WindowState!=WindowState.Minimized)
                    await Check(Current,generation);
            };
            heartbeat.Start();
            Form.Loaded+=delegate {if(Current==null && !FilesActive) ListWindows();};
        }
        void Launch(string file,string arguments) {
            try {Process.Start(new ProcessStartInfo(file,arguments){UseShellExecute=false});}
            catch(Exception) {Status("系统未能打开此入口");}
        }
        void Copy(string data) {
            try {Clipboard.SetText(data);Status("已复制到剪贴板");}
            catch(ExternalException) {Status("剪贴板忙，请再试一次");}
        }
        internal string Report() {
            var lines=new List<string> {Current.Info, "窗口标题    "+Current.Title,"响应状态    "+health};
            foreach(string key in fieldOrder)
                if(key!="程序文件") lines.Add(key+"    "+fields[key].Text.Replace("\n","\r\n    "));
            return String.Join("\r\n",lines);
        }
        void StopDrag() {
            dragging=false;preview.Stop();
            if(pick.IsMouseCaptured) pick.ReleaseMouseCapture();
            Mouse.OverrideCursor=null;
            Text("Heading").Text="拖动准星到目标窗口";
            Text("Hint").Text="松开鼠标，查看进程和控件";
        }
        internal async Task Delayed() {
            if(waiting || busy) return;
            waiting=true;Form.Hide();
            try {
                await Task.Delay(3000);
                if(closed) return;
                Choose(PickTarget());
                if(elementRead!=null) await Task.WhenAny(elementRead,Task.Delay(500));
            } finally {
                waiting=false;
                if(!closed) {Form.Show();Form.Activate();}
            }
        }
        bool Listing { get {return Get<Border>("ListPage").Visibility==Visibility.Visible;} }
        internal void ListWindows() {
            if(busy) return;
            HideArgs();
            Visible("ListPage",true);Visible("Details",false);
            Visible("Back",Current!=null);Text("ToggleText").Text="刷新列表";
            windows.Clear(); windows.AddRange(Target.Windows());
            Filter();
            Status("选择窗口查看所属进程和显示设置。要查找占用文件的程序，请切换到「文件占用」。");
        }
        ImageSource IconFor(string path) {
            if(String.IsNullOrEmpty(path) || path.StartsWith(@"\\")) return null;
            ImageSource icon;
            if(icons.TryGetValue(path,out icon)) return icon;
            try {
                using(var i=System.Drawing.Icon.ExtractAssociatedIcon(path)) {
                    if(i!=null) {
                        icon=Imaging.CreateBitmapSourceFromHIcon(i.Handle,Int32Rect.Empty,System.Windows.Media.Imaging.BitmapSizeOptions.FromEmptyOptions());
                        icon.Freeze();
                    }
                }
            } catch(Exception) {icon=null;}
            if(icons.Count>=128) icons.Clear();
            icons[path]=icon;return icon;
        }
        void Filter() {
            var container=Get<StackPanel>("Items");
            string query=Get<TextBox>("Search").Text.Trim();
            Visible("Placeholder",Get<TextBox>("Search").Text.Length==0);
            container.Children.Clear();
            foreach(var target in windows) {
                int exactPid;
                if(query.StartsWith("PID ",StringComparison.OrdinalIgnoreCase) && Int32.TryParse(query.Substring(4),out exactPid)) {
                    if(target.Pid!=exactPid) continue;
                } else if(query.Length>0 && (target.Title+" "+target.Info).IndexOf(query,StringComparison.CurrentCultureIgnoreCase)<0) continue;
                var row=new DockPanel {LastChildFill=true};
                var appIcon=new Image {Width=26,Height=26,Source=IconFor(target.Path),Margin=new Thickness(0,0,13,0)};
                RenderOptions.SetBitmapScalingMode(appIcon,BitmapScalingMode.HighQuality); row.Children.Add(appIcon);
                var id=new TextBlock {Text="PID "+target.Pid,Foreground=Ink("#205D9B"),FontFamily=new FontFamily("Segoe UI"),
                    VerticalAlignment=VerticalAlignment.Center,Margin=new Thickness(8,0,0,0)};
                DockPanel.SetDock(id,Dock.Right);row.Children.Add(id);
                var words=new StackPanel();
                words.Children.Add(new TextBlock {Text=target.Title,TextTrimming=TextTrimming.CharacterEllipsis,FontWeight=FontWeights.SemiBold});
                words.Children.Add(new TextBlock {Text=target.Exe+(Native.IsIconic(target.Root) ? "  ·  已最小化" : ""),
                    FontSize=12,Foreground=Ink("#526A85"),TextTrimming=TextTrimming.CharacterEllipsis,Margin=new Thickness(0,2,0,0)});
                row.Children.Add(words);
                var b=new Button {Tag=target,Content=row,ToolTip=target.Title,HorizontalContentAlignment=HorizontalAlignment.Stretch,
                    BorderBrush=Ink("#E8EEF5"),Padding=new Thickness(12,8,12,8),Margin=new Thickness(0,0,3,5)};
                b.Click+=delegate {Choose(target);};
                container.Children.Add(b);
            }
            Text("ListTitle").Text="已打开的窗口  ·  "+container.Children.Count;
            Visible("NoResults",container.Children.Count==0);Get<ScrollViewer>("ListScroll").ScrollToTop();
        }
        void Details() {
            if(Current==null) return;
            Visible("ListPage",false);Visible("Details",true);Text("ToggleText").Text="窗口列表";
            Status("F5 刷新当前窗口，Esc 返回窗口列表");
        }
        void Refresh() {
            if(busy) return;
            if(Listing || Current==null) {ListWindows();return;}
            if(!Current.Valid) {Stale();return;}
            Target t=Target.From(Current.Root,null);
            if(t==null || t.Pid!=Current.Pid) {Stale();return;}
            if(Current.Spot.HasValue && Native.WindowFromPoint(Current.Spot.Value)==Current.Hit)
                t=Target.From(Current.Hit,Current.Spot) ?? t;
            Choose(t,true);
        }
        void ShowTab() {
            bool proc=Get<RadioButton>("ProcTab").IsChecked==true;
            Visible("WinView",Get<RadioButton>("WinTab").IsChecked==true);
            Visible("ProcView",proc);
            Visible("ActView",Get<RadioButton>("ActTab").IsChecked==true);
            if(!proc) HideArgs();
            Get<ScrollViewer>("Scroll").ScrollToTop();
        }
        void HideArgs() {
            argGeneration++;Text("Args").Text="";Visible("Args",false);
            Btn("ShowArgs").Content="查看启动参数";
        }
        async Task Arguments() {
            if(Text("Args").Visibility==Visibility.Visible) {HideArgs();return;}
            var t=Current;
            if(t==null || !t.Valid) {Stale();return;}
            int n=++argGeneration;
            Visible("Args",true);Text("Args").Text="查询中…";Btn("ShowArgs").Content="隐藏启动参数";
            string data=await Timed(delegate {return Family.Command(t);},"查询失败或权限不足",4500);
            if(n==argGeneration && Current==t) {Text("Args").Text=data;Text("Args").BringIntoView();}
        }
        internal static async Task<T> Timed<T>(Func<T> action,T fallback,int ms) {
            var work=Task.Run(delegate {try {return action();} catch(Exception) {return fallback;}});
            if(await Task.WhenAny(work,Task.Delay(ms))==work) return await work;
            return fallback;
        }
        void Health(string state) {
            health=state;Text("Health").Text=state;
            bool green=state=="响应正常",red=state=="无响应" || state=="响应超时";
            Text("Health").Foreground=Ink(green ? "#006449" : red ? "#A92C22" : "#455E77");
            Get<Border>("Badge").Background=Ink(green ? "#DFF6EC" : red ? "#FEE9E6" : "#EAF0F8");
        }
        void Stale() {
            Health("窗口已关闭");HideArgs();
            Btn("ShowArgs").IsEnabled=false;
            Btn("Pin").IsEnabled=Btn("SetOpacity").IsEnabled=Btn("Undo").IsEnabled=false;
            Get<Slider>("OpacitySlider").IsEnabled=false;
            Text("OpNote").Text="窗口已关闭，操作已停用。";
            Status("已保留最后一次结果，请重新选取窗口");
        }
        async Task Check(Target t,int version) {
            if(!t.Valid) {Stale();return;}
            checking=true;
            string state=await Timed(delegate {return Native.Response(t.Root);},"未能判断",1100);
            if(version!=generation || closed) return;
            checking=false;
            if(!t.Valid) {Stale();return;}
            Health(state); Geometry(t);Buttons(t,false);
        }
        void Geometry(Target t) {
            var r=Native.Frame(t.Root);
            bool mini=Native.IsIconic(t.Root);
            Put("窗口位置",mini ? "已最小化" : "X "+r.Left+"     Y "+r.Top);
            Put("窗口尺寸",mini ? "已最小化" : r.Size+"     ·     "+Native.GetDpiForWindow(t.Root)+" DPI");
            Put("窗口状态",(mini ? "最小化" : Native.IsZoomed(t.Root) ? "最大化" : "普通")+
                (WindowChanges.Pinned(t.Root) ? "    ·    已置顶" : "    ·    未置顶"));
        }
        // Preview uses only the illustration. The selected HWND changes on explicit apply.
        void OpacityPreview() {
            var slider=Get<Slider>("OpacitySlider");
            int value=(int)Math.Round(slider.Value);
            bool pending=currentOpacity.HasValue && value!=currentOpacity.Value;
            Get<Border>("PreviewWindow").Opacity=value/100.0;
            Text("PreviewLabel").Text=value==100 ? "效果预览   ·   蓝色窗口完全不透明" :
                "效果预览   ·   蓝色窗口半透明";
            Text("Percent").Text=currentOpacity.HasValue ? (pending?"预览 ":"当前 ")+value+"%" : "—";
            Btn("SetOpacity").IsEnabled=pending && slider.IsEnabled && !busy;
            Text("LayerNote").Text=!currentOpacity.HasValue ? "该应用自行绘制透明效果，已停用调整。" :
                pending ? "目标窗口当前为 "+currentOpacity+"%。拖动只改变示意图，点击「应用到目标窗口」才生效。" :
                "拖动滑块预览效果，再点「应用到目标窗口」。";
        }
        void Buttons(Target t,bool reset) {
            if(busy) return;
            bool pinned=WindowChanges.Pinned(t.Root);
            bool can=t.CanChange && health=="响应正常";
            var layer=WindowChanges.Layer.Read(t.Root);
            Text("OpNote").Text=can ? "只调整选中的窗口。右上角的「本工具置顶」只控制助手。" :
                health=="检测中" ? "正在检查窗口状态…" : "系统窗口、未响应或权限受限的目标仅可查看。";
            Text("PinState").Text=pinned ? "目标窗口已置顶" : "目标窗口未置顶";
            Btn("Pin").Content=pinned ? "取消目标置顶" : "置顶目标窗口";
            Btn("Pin").IsEnabled=can;
            var slider=Get<Slider>("OpacitySlider");
            bool follow=reset || !currentOpacity.HasValue || slider.Value==currentOpacity.Value;
            currentOpacity=layer.Supported ? (int?)layer.Percent : null;
            slider.IsEnabled=can && layer.Supported;
            Visible("OpacityDemo",layer.Supported);
            if(follow) slider.Value=Math.Max(35,layer.Percent);
            OpacityPreview();
            Btn("Undo").IsEnabled=changes.Dirty(t);
        }
        internal async Task Change(int? percent) {
            var t=Current;
            if(t==null || busy) return;
            if(!t.Valid) {Stale();return;}
            busy=true;
            Get<Slider>("OpacitySlider").IsEnabled=false;
            Btn("Pin").IsEnabled=Btn("SetOpacity").IsEnabled=Btn("Undo").IsEnabled=false;
            Btn("ToggleList").IsEnabled=Btn("Delay").IsEnabled=Btn("Refresh").IsEnabled=false;
            Status("正在应用窗口设置…");
            try {Status(await Task.Run(delegate {return changes.Apply(t,percent);}));}
            catch(Exception) {Status("应用设置失败，请刷新后重试");}
            finally {
                busy=false;Btn("ToggleList").IsEnabled=Btn("Delay").IsEnabled=Btn("Refresh").IsEnabled=true;
                if(t.Valid) {Geometry(t);Buttons(t,percent.HasValue);} else Stale();
            }
        }
        internal async void Choose(Target t,bool refresh=false) {
            if(busy) return;
            if(t==null || !t.Valid) {
                if(!Listing) ListWindows();
                Status("没有选中其他有效窗口，请重新选取");return;
            }
            Current=t;int version=++generation;
            HideArgs();Btn("ShowArgs").IsEnabled=true;
            if(!refresh) Get<RadioButton>("WinTab").IsChecked=true;
            Details();ShowTab();
            foreach(var f in fields.Values) Set(f,"—");
            Visible("Protected",false);Health("检测中");
            var elem=elementRead=Timed(delegate {return ElementInfo.Read(t);},new ElementInfo {Kind="未能识别 · "+t.HitClass},1500);
            var family=Timed(delegate {return Family.Read(t);},new Family(),4500);
            var signature=Timed(delegate {return Signature.Read(t.Path);},new Signature {Status="无法完成离线验证"},7500);
            var check=Check(t,version);
            Text("Pid").Text="PID "+t.Pid;
            Set(Text("Exe"),t.Exe);Set(Text("Caption"),t.Title);
            var logo=IconFor(t.Path);Get<Image>("Logo").Source=logo;Visible("Logo",logo!=null);
            string path=t.Path.Length==0 ? "无法读取路径，可能受权限限制" : t.Path;
            Btn("Location").IsEnabled=t.Path.Length!=0;
            Put("程序路径",path);Put("程序文件",path);
            Put("窗口句柄",Native.Hex(t.Root)+"     ·     线程 "+t.Tid);
            Put("窗口类名",t.ClassName);Geometry(t);
            Put("取点位置",t.Spot.HasValue ? t.Spot.Value.ToString()+" px" : "从窗口列表选择");
            Put("控件类型",t.Spot.HasValue ? "识别中…" : "拖动准星到控件上可识别类型");
            Put("命中句柄",Native.Hex(t.Hit));Put("命中类名",t.HitClass);Put("命中进程",t.HitInfo);
            Put("启动时间",t.Start==0 ? "未知" : DateTime.FromFileTime(t.Start).ToString("yyyy-MM-dd HH:mm:ss"));
            Put("父进程","查询中…");Put("嵌入签名","离线验证中…");
            Buttons(t,true);
            var info=await elem;
            if(closed || version!=generation) return;
            Put("控件类型",info.Kind);Put("控件框架",info.Source);Visible("Protected",info.Password);
            if(info.Password) Text("ManagerHelp").Text=ManagerHint(t.Exe);
            var proc=await family;
            if(closed || version!=generation) return;
            Put("父进程",proc.Parent);Put("子进程",proc.Children);
            var sig=await signature;
            if(closed || version!=generation) return;
            Put("公司信息",sig.Company);Put("文件版本",sig.Version);Put("签名者",sig.Signer);Put("嵌入签名",sig.Status);
            await check;
        }
        static string ManagerHint(string exe) {
            const string note="仅识别密码框，不读取输入内容。";
            switch(exe.ToLowerInvariant()) {
                case "msedge.exe":return note+"请在 Edge 设置的“密码和自动填充”中打开 Microsoft 密码管理器。";
                case "chrome.exe":return note+"请在 Chrome 菜单的“密码和自动填充”中打开 Google 密码管理工具。";
                case "firefox.exe":return note+"请在 Firefox 菜单中打开“密码”。";
                default:return note+"请在应用或浏览器内管理密码。下方入口仅管理 Windows 保存的凭据。";
            }
        }
        [STAThread] public static void Main(string[] args) {
            // Explorer may set the new process's working directory to the selected folder.
            if(args.Length==1) {
                try {
                    args[0]=Path.GetFullPath(args[0]);
                    Environment.CurrentDirectory=AppDomain.CurrentDomain.BaseDirectory;
                } catch(Exception) { /* The path validator reports invalid input in the file view. */ }
            }
            var app=new Application();
            var probe=new InspectorApp();
            if(args.Length==1) {
                probe.Get<RadioButton>("FileMode").IsChecked=true;
                probe.Form.Loaded+=delegate {probe.AcceptPath(args[0]);};
            }
            app.Run(probe.Form);
        }
    }
}
