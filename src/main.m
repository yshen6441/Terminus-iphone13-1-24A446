#import "krw.h"
#import "apn_enable.h"

#import <UIKit/UIKit.h>
#import <sys/sysctl.h>
#import <errno.h>
#import <string.h>

static NSString *SystemValue(const char *name)
{
    size_t size = 0;
    if (sysctlbyname(name, NULL, &size, NULL, 0) != 0 || size < 2) {
        return @"?";
    }
    NSMutableData *data = [NSMutableData dataWithLength:size];
    if (sysctlbyname(name, data.mutableBytes, &size, NULL, 0) != 0) {
        return @"?";
    }
    return [NSString stringWithUTF8String:data.bytes] ?: @"?";
}

@interface APNViewController : UIViewController
@property(nonatomic) UITextView *output;
@property(nonatomic) UIButton *goButton;
@property(nonatomic) UIButton *ctwapButton;
@property(nonatomic) UIButton *rebootButton;
@property(nonatomic) NSMutableArray<NSString *> *pendingLogs;
@property(nonatomic) BOOL logFlushPending;
@property(nonatomic) BOOL running;
@property(nonatomic, strong) NSFileHandle *fileLog;
@end

@implementation APNViewController

- (NSString *)headerText
{
    return [NSString stringWithFormat:
        @"APN Enabler (iOS 27)\n%@ / %@\n\n按“一键开启 APN 设置”，完成后重启手机生效。\n",
        SystemValue("hw.machine"), SystemValue("kern.osversion")];
}

- (void)viewDidLoad
{
    [super viewDidLoad];
    self.view.backgroundColor = UIColor.blackColor;

    self.output = [UITextView new];
    self.output.translatesAutoresizingMaskIntoConstraints = NO;
    self.output.backgroundColor = UIColor.blackColor;
    self.output.textColor = UIColor.whiteColor;
    self.output.font = [UIFont monospacedSystemFontOfSize:12
                                                   weight:UIFontWeightRegular];
    self.output.editable = NO;
    self.output.alwaysBounceVertical = YES;
    self.output.text = self.headerText;
    self.pendingLogs = [NSMutableArray array];

    NSString *logPath = [[NSSearchPathForDirectoriesInDomains(
        NSDocumentDirectory, NSUserDomainMask, YES) firstObject]
        stringByAppendingPathComponent:@"APN.log"];
    if (![NSFileManager.defaultManager fileExistsAtPath:logPath]) {
        [NSFileManager.defaultManager createFileAtPath:logPath contents:nil
                                             attributes:nil];
    }
    self.fileLog = [NSFileHandle fileHandleForWritingAtPath:logPath];
    [self.fileLog seekToEndOfFile];

    self.goButton = [UIButton buttonWithType:UIButtonTypeSystem];
    self.goButton.translatesAutoresizingMaskIntoConstraints = NO;
    self.goButton.backgroundColor = UIColor.whiteColor;
    self.goButton.tintColor = UIColor.blackColor;
    self.goButton.titleLabel.font = [UIFont monospacedSystemFontOfSize:14
                                                             weight:UIFontWeightSemibold];
    [self.goButton setTitle:@"一键开启 APN 设置" forState:UIControlStateNormal];
    [self.goButton addTarget:self action:@selector(runAPN)
             forControlEvents:UIControlEventTouchUpInside];

    self.ctwapButton = [UIButton buttonWithType:UIButtonTypeSystem];
    self.ctwapButton.translatesAutoresizingMaskIntoConstraints = NO;
    self.ctwapButton.backgroundColor = UIColor.whiteColor;
    self.ctwapButton.tintColor = UIColor.blackColor;
    self.ctwapButton.titleLabel.font = [UIFont monospacedSystemFontOfSize:13
                                                                weight:UIFontWeightSemibold];
    [self.ctwapButton setTitle:@"ctwap + 代理 10.0.0.200:80"
             forState:UIControlStateNormal];
    [self.ctwapButton addTarget:self action:@selector(runCtwap)
              forControlEvents:UIControlEventTouchUpInside];

    self.rebootButton = [UIButton buttonWithType:UIButtonTypeSystem];
    self.rebootButton.translatesAutoresizingMaskIntoConstraints = NO;
    self.rebootButton.backgroundColor = UIColor.whiteColor;
    self.rebootButton.tintColor = UIColor.redColor;
    self.rebootButton.titleLabel.font = [UIFont monospacedSystemFontOfSize:14
                                                                weight:UIFontWeightSemibold];
    [self.rebootButton setTitle:@"重启系统" forState:UIControlStateNormal];
    [self.rebootButton addTarget:self action:@selector(rebootSystem)
               forControlEvents:UIControlEventTouchUpInside];

    UIStackView *buttons = [[UIStackView alloc]
        initWithArrangedSubviews:@[self.goButton, self.ctwapButton,
                                   self.rebootButton]];
    buttons.translatesAutoresizingMaskIntoConstraints = NO;
    buttons.axis = UILayoutConstraintAxisVertical;
    buttons.spacing = 8;
    buttons.distribution = UIStackViewDistributionFill;

    [self.view addSubview:self.output];
    [self.view addSubview:buttons];
    UILayoutGuide *safe = self.view.safeAreaLayoutGuide;
    NSLayoutConstraint *h1 = [self.goButton.heightAnchor constraintEqualToConstant:44];
    NSLayoutConstraint *h2 = [self.ctwapButton.heightAnchor constraintEqualToConstant:44];
    NSLayoutConstraint *h3 = [self.rebootButton.heightAnchor constraintEqualToConstant:44];
    [NSLayoutConstraint activateConstraints:@[
        [self.output.topAnchor constraintEqualToAnchor:safe.topAnchor],
        [self.output.leadingAnchor constraintEqualToAnchor:safe.leadingAnchor
                                                  constant:12],
        [self.output.trailingAnchor constraintEqualToAnchor:safe.trailingAnchor
                                                   constant:-12],
        [self.output.bottomAnchor constraintEqualToAnchor:buttons.topAnchor],
        [buttons.leadingAnchor constraintEqualToAnchor:self.output.leadingAnchor],
        [buttons.trailingAnchor constraintEqualToAnchor:self.output.trailingAnchor],
        [buttons.bottomAnchor constraintEqualToAnchor:safe.bottomAnchor
                                             constant:-10],
        h1, h2, h3,
    ]];
}

- (void)appendNow:(NSString *)line
{
    self.output.text = [self.output.text stringByAppendingFormat:@"%@\n", line];
    [self.output scrollRangeToVisible:NSMakeRange(self.output.text.length, 0)];
    if (self.fileLog) {
        NSString *fileLine = [NSString stringWithFormat:
            @"[%@] %@\n", [NSDate date], line];
        NSData *data = [fileLine dataUsingEncoding:NSUTF8StringEncoding];
        @synchronized (self.fileLog) {
            @try {
                [self.fileLog writeData:data];
                [self.fileLog synchronizeFile];
            } @catch (__unused NSException *exception) {
            }
        }
    }
}

- (void)flushLogs
{
    if (!self.pendingLogs.count) return;
    [self appendNow:[self.pendingLogs componentsJoinedByString:@"\n"]];
    [self.pendingLogs removeAllObjects];
}

- (void)append:(NSString *)line
{
    if (!line.length) return;
    dispatch_async(dispatch_get_main_queue(), ^{
        [self flushLogs];
        [self appendNow:line];
    });
}

- (void)appendLog:(NSString *)line
{
    if (!line.length) return;
    dispatch_async(dispatch_get_main_queue(), ^{
        [self.pendingLogs addObject:line];
        if (self.logFlushPending) return;
        self.logFlushPending = YES;
        dispatch_after(dispatch_time(DISPATCH_TIME_NOW, 250 * NSEC_PER_MSEC),
                       dispatch_get_main_queue(), ^{
            self.logFlushPending = NO;
            [self flushLogs];
        });
    });
}

- (void)appendStage:(NSString *)title
{
    [self append:[NSString stringWithFormat:@"\n== %@ ==", title]];
}

- (void)setButton:(NSString *)title enabled:(BOOL)enabled
{
    dispatch_async(dispatch_get_main_queue(), ^{
        [self.goButton setTitle:title forState:UIControlStateNormal];
        self.goButton.enabled = enabled;
    });
}

- (void)runAPN
{
    [self runAPNWithPreset:NO];
}

- (void)runCtwap
{
    [self runAPNWithPreset:YES];
}

- (void)runAPNWithPreset:(BOOL)ctwapPreset
{
    if (self.running) return;
    self.running = YES;
    self.goButton.enabled = NO;
    self.ctwapButton.enabled = NO;
    [self.goButton setTitle:@"运行中..." forState:UIControlStateNormal];
    self.output.text = self.headerText;
    [self appendStage:@"1/2  Initialize kernel R/W"];
    [self append:@"Resolving KASLR and setting up the kernel primitive."];

    dispatch_async(dispatch_get_global_queue(QOS_CLASS_USER_INITIATED, 0), ^{
        krw_log_block_t logger = ^(NSString *line) {
            [self appendLog:line];
        };
        int status = krw_init(logger);
        if (status == KRWStatusSlideStaged) {
            [self append:@"KASLR slide cached. Continuing initialization."];
            status = krw_init(logger);
        }
        if (status != KRWStatusOK) {
            [self appendStage:@"FAIL"];
            [self append:[NSString stringWithFormat:@"kernel R/W init failed: %@",
                krw_last_error() ?: @"unknown"]];
            self.running = NO;
            [self setButton:@"重试" enabled:YES];
            return;
        }
        KRWInfo info = krw_info();
        [self append:[NSString stringWithFormat:
            @"kernel R/W ready slide=%#llx base=%#llx",
            info.kernelSlide, info.kernelBase]];

        [self appendStage:@"2/2  Enable APN settings"];
        apn_set_ctwap_preset(ctwapPreset);
        int rc = apn_enable_run(^(NSString *line) {
            [self appendLog:line];
        });
        if (rc == 0) {
            // Raise this process's ucred uid to 0 while KRW is still live so
            // the reboot() syscall is allowed from the reboot button below.
            int pr = apn_prepare_reboot(^(NSString *line) {
                [self appendLog:line];
            });
            [self append:[NSString stringWithFormat:@"prepare reboot=%d", pr]];
        }
        // Tear the socket carrier down before returning; leaving it installed
        // makes the kernel panic in sbflush when this app is later killed.
        int deinitStatus = krw_deinit();
        [self append:[NSString stringWithFormat:@"krw_deinit status=%d", deinitStatus]];
        if (rc == 0) {
            [self appendStage:@"SUCCESS"];
            [self append:@"APN 设置已开启。请重启手机后在 设置 -> 蜂窝网络 中查看。"];
        } else {
            [self appendStage:@"FAIL"];
            [self append:[NSString stringWithFormat:
                @"开启 APN 设置失败 (rc=%d): %@", rc,
                krw_last_error() ?: @"see log above"]];
        }
        self.running = NO;
        dispatch_async(dispatch_get_main_queue(), ^{
            self.ctwapButton.enabled = YES;
        });
        [self setButton:(rc == 0 ? @"已完成，重启生效" : @"重试")
                enabled:(rc != 0)];
    });
}

- (void)rebootSystem
{
    if (self.running) return;
    [self append:@"正在重启系统..."];
    dispatch_after(dispatch_time(DISPATCH_TIME_NOW, 400 * NSEC_PER_MSEC),
                   dispatch_get_main_queue(), ^{
        extern int reboot(int);
        int r = reboot(0);
        [self append:[NSString stringWithFormat:
            @"reboot() 返回 %d errno=%d (%s)", r, errno, strerror(errno)]];
    });
}

@end


@interface APNSceneDelegate : UIResponder <UIWindowSceneDelegate>
@property(nonatomic, strong) UIWindow *window;
@end

@implementation APNSceneDelegate

- (void)scene:(UIScene *)scene
    willConnectToSession:(UISceneSession *)session
                 options:(UISceneConnectionOptions *)connectionOptions
{
    if (![scene isKindOfClass:UIWindowScene.class]) return;
    self.window = [[UIWindow alloc] initWithWindowScene:(UIWindowScene *)scene];
    APNViewController *root = [APNViewController new];
    self.window.rootViewController = [[UINavigationController alloc]
        initWithRootViewController:root];
    [self.window makeKeyAndVisible];
}

@end

@interface APNAppDelegate : UIResponder <UIApplicationDelegate>
@property(nonatomic, strong) UIWindow *window;
@end

@implementation APNAppDelegate

- (BOOL)application:(UIApplication *)application
    didFinishLaunchingWithOptions:(NSDictionary *)launchOptions
{
    // With the scene manifest present, APNSceneDelegate owns the window.
    return YES;
}

@end

int main(int argc, char *argv[])
{
    @autoreleasepool {
        return UIApplicationMain(argc, argv, nil,
                                 NSStringFromClass(APNAppDelegate.class));
    }
}
