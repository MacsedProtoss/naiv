"""Paths, whitelists, and exclusion rules for naiOS rootfs builds."""

from __future__ import annotations

from pathlib import Path

PKG_DIR = Path(__file__).resolve().parent
TOOLS_DIR = PKG_DIR.parent
NAI_ROOT = TOOLS_DIR.parent
DEFAULT_SOURCE_IMG = Path.home() / ".nai/cache/macos-golden-gate-base/disk-prepared.img"
DEFAULT_NAI_VMM = NAI_ROOT / "target/release/nai-vmm"

KEEP_LPROJ_NAMES = frozenset({"en.lproj", "English.lproj", "Base.lproj"})

# ---------------------------------------------------------------------------
# Whitelists & Excludes
# ---------------------------------------------------------------------------

USR_CORE_EXCLUDES = (
    "standalone",
    "libexec",
    "share/doc",
    "share/man",
    "share/emacs",
    "share/vim",
    "share/tokenizer",
    "share/firmware",
    "share/morphun",
    "share/langid",
    "share/cups",
    "share/germantok",
    "lib/python*",
    "lib/ruby*",
    "lib/perl*",
    "lib/usd",
    "bin/parl*",
    "bin/vim",
    "bin/assetutil",
    "bin/layerutil",
    "bin/kmutil",
)

USR_CORE_ONLY_EXCLUDES = (
    "share/i18n",
    "share/locale",
    "share/icu/icudt*.dat",
)

LIBEXEC_ALLOW = (
    "xpcproxy", "cc_fips_test", "dirs_cleaner", "dirhelper", "init_data_protection",
    "init_featureflags", "prng_seedctl", "rootless-init", "tzinit", "xpcroleaccountd",
    "launchd_startx", "sshd", "sshd-keygen-wrapper", "sshd-session", "sshd-auth",
    "sftp-server", "ssh-keysign", "ssh-pkcs11-helper", "ssh-sk-helper",
    "opendirectoryd", "dspluginhostd", "configd", "UserEventAgent", "logd", "notifyd",
    "amfid", "syspolicyd", "taskgated", "trustd", "secinitd", "secd", "SecurityAgent",
    "authopen", "security_authtrampoline",
    "apfs_boot_util", "apfsd", "diskmanagementd", "storagekitd", "mount_apfs",
    "sandboxd", "sandbox-compilerd",
    "mDNSResponder", "mDNSResponderHelper", "networkserviceproxy",
    "periodic-wrapper", "cron", "atrun",
    "PlistBuddy", "path_helper", "java_home",
    "getconf", "makewhatis",
)

CORE_SYSLIB_SUBS = (
    "LaunchDaemons", "LaunchAgents", "Sandbox", "Security", "DirectoryServices",
    "OpenDirectory", "LifecyclePolicy", "RunningBoard",
    "Frameworks/CoreServices.framework",
    "CoreServices/SystemVersion.plist", "CoreServices/SystemVersionCompat.plist",
)

CORE_SYSLIB_EXCLUDES = (
    "*.lproj",
    "Metadata.framework",
    "Resources/*.car",
    "Resources/*.icns",
    "Resources/*.tiff",
    "Resources/*.png",
    "Resources/*.mov",
)

CORE_FILESYSTEMS = ("apfs.fs", "lifs.fs", "virtiofs.fs", "devfs.fs")

GUI_LIBEXEC_ALLOW = (
    "hidd", "lsd", "runningboardd", "displaypolicyd", "colorsync.displayservices", "pboard",
    "securityd_system", "trustdFileHelper", "coreauthd", "containermanagerd_system",
    "containermanagerd", "usermanagerd", "diskarbitrationd", "pkd", "swcd",
    "ApplicationFirewall", "AirPlayXPCHelper",
    "nehelper", "colorsyncd", "corebrightnessd", "logd_helper", "storagekitd",
)

GUI_EXTRA_LIBEXEC_BINS = (
    "AppleVirtualPlatformHIDBridge",
    "kernelmanagerd",
    "kernelmanager_helper",
)

GUI_METAL_EXTENSIONS = (
    "AppleParavirtGPUMetalIOGPUFamily.bundle",
    "AppleMetalOpenGLRenderer.bundle",
)

GUI_SUPPORT_SUBS = (
    "ColorSync", "Keyboard Layouts", "Input Methods", "CoreImage",
    "SystemConfiguration", "UserEventPlugins", "User Template", "ImageIO",
)

GUI_CORESERVICES_EXCLUDES = (
    "RawCamera.bundle", "RawCameraSupport.bundle", "BluetoothUIService.app",
    "Setup Assistant.app", "RemoteManagement", "ManagedClient.app",
    "Certificate Assistant.app", "Software Update.app", "Siri.app", "Spotlight.app",
    "Feedback Assistant.app", "Diagnostics Reporter.app", "Problem Reporter.app",
    "ReportPanic.app", "CoreLocationAgent.app", "AirPlayUIAgent.app",
    "Photo Library Migration Utility.app", "Install in Progress.app",
)

GUI_FRAMEWORKS_EXCLUDES = (
    "Vision.framework", "Ruby.framework", "CreateML.framework", "CreateMLComponents.framework",
    "MetalPerformancePrimitives.framework",
    "PHASE.framework", "SoundAnalysis.framework", "OpenCL.framework", "CoreTelephony.framework",
    "FinanceKit.framework", "MusicUnderstanding.framework", "RealityKit.framework",
    "MapKit.framework", "Photos.framework", "PhotosUI.framework", "Speech.framework",
    "StoreKit.framework", "GameController.framework", "WidgetKit.framework",
    "Intents.framework", "HomeKit.framework", "HealthKit.framework", "PassKit.framework",
    "ManagedAppDistribution.framework", "Virtualization.framework",
    "CompositorServices.framework", "CoreLocation.framework",
)

GUI_PRIVATEFRAMEWORKS_EXCLUDES = (
    "MediaAnalysis*", "CoreRE*", "VisualLookUp*", "CoreEmoji*", "EmbeddingCore*", "CoreFP*",
    "CVNLP*", "CoreSceneUnderstanding*", "TextToSpeech*", "VisionCore*", "CoreHandwriting*",
    "TextRecognition*", "VoiceServices*", "Siri*", "Assistant*", "Intelligence*", "Generative*",
    "Photos*", "Photo*", "Biome*", "Spotlight*", "Trial*", "Tips*", "Weather*", "Stocks*", "News*",
    "HomeKit*", "Music*", "Podcasts*", "TV*", "Maps*", "GeoServices*", "PassKit*", "Finance*",
    "Health*", "Fitness*", "GameCenter*", "ScreenTime*", "FamilyCircle*", "CloudPhoto*",
    "CoreSpeech*", "Speech*", "Translation*", "NaturalLanguage*", "Proactive*", "Personalization*",
    "Suggestions*", "CoreSuggestions*", "Relevance*", "CoreKnowledge*", "Knowledge*", "Search*",
    "Parsec*", "Mail*", "Messages*", "IMCore*", "IMShared*", "ChatKit*", "FaceTime*", "Telephony*",
    "CallHistory*", "Contacts*", "Calendar*", "Reminder*", "Notes*", "Books*", "Safari*",
    "AppleMediaServices*", "StoreServices*", "CommerceKit*", "SoftwareUpdate*",
    "MobileSoftwareUpdate*", "SetupAssistant*", "BridgeOS*", "Biometric*", "AppleID*",
    "CloudKit*", "iCloud*", "FindMy*", "FMF*", "AOS*", "AppleAccount*", "CoreDuet*", "Duet*",
    "Powerlog*", "PerfPower*", "Signpost*", "Diagnostic*", "CrashReporter*", "Analytics*",
    "DifferentialPrivacy*", "CoreML*", "Espresso*", "ANE*", "Monarch*", "Morphun*", "CoreNLP*",
    "Linguistic*", "Lexicon*", "ProofReader*", "DataDetectors*", "Aerial*",
    "ScreenSaver*", "QuickLook*", "FileProvider*", "CloudDocs*", "MediaRemote*",
    "MediaExperience*", "Celestial*", "Bluetooth*", "CoreBluetooth*",
    "IOBluetooth*", "WiFi*", "CoreWiFi*", "CoreLocation*", "Location*", "AirPlay*",
    "Rapport*", "Sharing*", "Continuity*", "Sidecar*", "UniversalControl*", "Pencil*",
    "Matter*",
    "FRC.framework", "GESS.framework", "AMPDevices.framework", "AMPLibrary.framework",
    "Vista.framework", "AvatarKitContent.framework", "CoreUSDEdit.framework",
    "AppleDepth.framework", "SystemMigration.framework", "Slideshows.framework",
    "CoreLSKD.framework", "CoreKE.framework", "GeoKit.framework", "ToneLibrary.framework",
    "ScreenReader.framework", "AppleISPEmulator.framework", "MXI.framework",
    "TuriCore.framework", "ANSTKit.framework", "AccessibilitySharedSupport.framework",
    "RemoteCompositorServices.framework", "GameStoreKit.framework",
    "HeadphoneSettingsUI.framework", "IDS.framework", "AppStoreDaemon.framework",
)

GUI_RESTORE_PRIVATEFRAMEWORKS = (
    "ContactsPersistence.framework",
    "FileProvider.framework",
)

GUI_FONT_PATTERNS = (
    "SF*", "Helvetica*", "Menlo*", "Monaco*", "Times*", "Courier*", "Geneva*",
    "LucidaGrande*", "LastResort*", "Symbol*", "ZapfDingbats*", "AppleSymbols*",
    "NewYork*", "Keyboard*", "MarkerFelt*", "ADTNumeric*",
)

GUI_HID_PLUGINS = ("IOHIDLib.plugin", "IOHIDNXEventRouter.plugin")

GUI_DRIVER_EXTENSIONS = (
    "com.apple.AppleUserHIDDrivers.dext",
    "com.apple.DriverKit-UVCUserService.dext",
)

GUI_REMOVE_LAUNCHD_PLISTS = (
    "System/Library/LaunchDaemons/com.apple.logd.plist",
    "System/Library/LaunchDaemons/com.apple.analyticsd.plist",
    "System/Library/LaunchDaemons/com.apple.biomed.plist",
    "System/Library/LaunchDaemons/com.apple.biometrickitd.plist",
    "System/Library/LaunchAgents/com.apple.BiomeAgent.plist",
    "System/Library/LaunchAgents/com.apple.biomesyncd.plist",
)

LAUNCHD_ALLOW_EXACT = frozenset({
    # Core Darwin / XPC / Directory / Security daemons
    "/System/Library/LaunchDaemons/com.apple.opendirectoryd.plist",
    "/System/Library/LaunchDaemons/com.apple.notifyd.plist",
    "/System/Library/LaunchDaemons/com.apple.cfprefsd.xpc.daemon.plist",
    "/System/Library/LaunchDaemons/com.apple.distnoted.xpc.daemon.plist",
    "/System/Library/LaunchDaemons/com.apple.logd.plist",
    "/System/Library/LaunchDaemons/com.apple.logd_helper.plist",
    "/System/Library/LaunchDaemons/com.apple.syslogd.plist",
    "/System/Library/LaunchDaemons/com.apple.diskarbitrationd.plist",
    "/System/Library/LaunchDaemons/com.apple.securityd.plist",
    "/System/Library/LaunchDaemons/com.apple.securityd.system.plist",
    "/System/Library/LaunchDaemons/com.apple.trustd.plist",
    "/System/Library/LaunchDaemons/com.apple.trustdFileHelper.plist",
    "/System/Library/LaunchDaemons/com.apple.tccd.system.plist",
    "/System/Library/LaunchDaemons/com.apple.security.syspolicy.plist",
    "/System/Library/LaunchDaemons/com.apple.syspolicyd.plist",
    "/System/Library/LaunchDaemons/com.apple.amfid.plist",
    "/System/Library/LaunchDaemons/com.apple.sandboxd.plist",
    "/System/Library/LaunchDaemons/com.apple.taskgated.plist",
    "/System/Library/LaunchDaemons/com.apple.taskgated-helper.plist",
    "/System/Library/LaunchDaemons/com.apple.containermanagerd.plist",
    "/System/Library/LaunchDaemons/com.apple.containermanagerd.system.plist",
    "/System/Library/LaunchDaemons/com.apple.mobile.usermanagerd.plist",
    "/System/Library/LaunchDaemons/com.apple.usermanagerd.plist",
    "/System/Library/LaunchDaemons/com.apple.UserEventAgent-System.plist",
    "/System/Library/LaunchDaemons/com.apple.runningboardd.plist",
    # CoreMediaIO USB UVC virtual camera services
    "/System/Library/LaunchDaemons/com.apple.cmio.registerassistantservice.plist",
    "/System/Library/LaunchDaemons/com.apple.cmio.uvcassistantextension.plist",
    "/System/Library/LaunchDaemons/com.apple.mDNSResponder.plist",
    "/System/Library/LaunchDaemons/com.apple.mDNSResponderHelper.plist",
    "/System/Library/LaunchDaemons/com.apple.configd.plist",
    "/System/Library/LaunchDaemons/com.apple.bsd.dirhelper.plist",
    "/System/Library/LaunchDaemons/com.apple.xpc.roleaccountd.plist",
    "/System/Library/LaunchDaemons/com.apple.rootless.init.plist",
    "/System/Library/LaunchDaemons/com.apple.tzinit.plist",
    "/System/Library/LaunchDaemons/com.apple.init_data_protection.plist",
    "/System/Library/LaunchDaemons/com.apple.init_featureflags.plist",
    "/System/Library/LaunchDaemons/com.apple.apfsd.plist",
    "/System/Library/LaunchDaemons/com.apple.lsd.plist",
    "/System/Library/LaunchDaemons/com.apple.nehelper.plist",
    "/System/Library/LaunchDaemons/com.apple.storagekitd.plist",
    # WindowServer / HID / CoreServices / LoginWindow
    "/System/Library/LaunchDaemons/com.apple.WindowServer.plist",
    "/System/Library/LaunchDaemons/com.apple.loginwindow.plist",
    "/System/Library/LaunchDaemons/com.apple.logind.plist",
    "/System/Library/LaunchDaemons/com.apple.authd.plist",
    "/System/Library/LaunchDaemons/com.apple.security.agent.login.plist",
    "/System/Library/LaunchDaemons/com.apple.security.authhost.plist",
    "/System/Library/LaunchDaemons/com.apple.security.authtrampoline.plist",
    "/System/Library/LaunchDaemons/com.apple.wallpaper.export.plist",
    "/System/Library/LaunchDaemons/com.apple.corebrightnessd.plist",
    "/System/Library/LaunchDaemons/com.apple.hidd.plist",
    "/System/Library/LaunchDaemons/com.apple.kernelmanagerd.plist",
    "/System/Library/LaunchDaemons/com.apple.kernelmanager_helper.plist",
    "/System/Library/LaunchDaemons/com.apple.Virtualization.AppleVirtualPlatformHIDBridge.plist",
    "/System/Library/LaunchDaemons/com.apple.coreservicesd.plist",
    "/System/Library/LaunchDaemons/com.apple.coreservices.launchservicesd.plist",
    "/System/Library/LaunchDaemons/com.apple.coreservices.appleevents.plist",
    "/System/Library/LaunchDaemons/com.apple.coreservices.sharedfilelistd.plist",
    "/System/Library/LaunchDaemons/com.apple.colorsync.displayservices.plist",
    "/System/Library/LaunchDaemons/com.apple.colorsyncd.plist",
    "/System/Library/LaunchDaemons/com.apple.displaypolicyd.plist",
    "/System/Library/LaunchDaemons/com.apple.iconservices.iconservicesd.plist",
    "/System/Library/LaunchDaemons/com.apple.iconservices.iconservicesagent.plist",
    "/System/Library/LaunchDaemons/com.apple.CoreAuthentication.daemon.plist",
    "/System/Library/LaunchDaemons/com.apple.secinitd.plist",
    "/System/Library/LaunchDaemons/com.apple.powerd.plist",
    "/System/Library/LaunchDaemons/com.apple.fseventsd.plist",
    "/System/Library/LaunchDaemons/com.apple.KernelEventAgent.plist",
    "/System/Library/LaunchDaemons/com.apple.DesktopServicesHelper.plist",
    # Minimal Aqua LaunchAgents
    "/System/Library/LaunchAgents/com.apple.cfprefsd.xpc.agent.plist",
    "/System/Library/LaunchAgents/com.apple.distnoted.xpc.agent.plist",
    "/System/Library/LaunchAgents/com.apple.lsd.plist",
    "/System/Library/LaunchAgents/com.apple.tccd.plist",
    "/System/Library/LaunchAgents/com.apple.pboard.plist",
    "/System/Library/LaunchAgents/com.apple.fontd.plist",
    "/System/Library/LaunchAgents/com.apple.Dock.plist",
    "/System/Library/LaunchAgents/com.apple.WindowManager.plist",
    "/System/Library/LaunchAgents/com.apple.SystemUIServer.plist",
    "/System/Library/LaunchAgents/com.apple.Finder.plist",
    "/System/Library/LaunchAgents/com.apple.talagent.plist",
    "/System/Library/LaunchAgents/com.apple.UserEventAgent-Aqua.plist",
    "/System/Library/LaunchAgents/com.apple.UserEventAgent-LoginWindow.plist",
    "/System/Library/LaunchAgents/com.apple.coreservices.uiagent.plist",
    "/System/Library/LaunchAgents/com.apple.coreservices.sharedfilelistd.plist",
    "/System/Library/LaunchAgents/com.apple.iconservices.iconservicesagent.plist",
    "/System/Library/LaunchAgents/com.apple.colorsync.useragent.plist",
    "/System/Library/LaunchAgents/com.apple.containermanagerd.plist",
    "/System/Library/LaunchAgents/com.apple.pluginkit.pkd.plist",
    "/System/Library/LaunchAgents/com.apple.CoreAuthentication.agent.plist",
    "/System/Library/LaunchAgents/com.apple.secinitd.plist",
    "/System/Library/LaunchAgents/com.apple.secd.plist",
    "/System/Library/LaunchAgents/com.apple.trustd.agent.plist",
    "/System/Library/LaunchAgents/com.apple.ViewBridgeAuxiliary.plist",
    "/System/Library/LaunchAgents/com.apple.TextInputMenuAgent.plist",
    "/System/Library/LaunchAgents/com.apple.TextInputSwitcher.plist",
    "/System/Library/LaunchAgents/com.apple.universalaccessd.plist",
    "/System/Library/LaunchAgents/com.apple.wallpaper.plist",
    "/System/Library/LaunchAgents/com.apple.FileProvider.plist",
    "/System/Library/LaunchAgents/com.apple.fileproviderd.plist",
})

CRYPTEX_CURRENT_FILES = (
    "os.dmg", "os.dmg.root_hash", "os.dmg.trustcache",
    "app.dmg", "app.dmg.root_hash", "app.dmg.trustcache",
    "BuildManifest.plist", "RestoreVersion.plist", "SystemVersion.plist",
)
