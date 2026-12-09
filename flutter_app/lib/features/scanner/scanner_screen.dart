// lib/features/scanner/scanner_screen.dart
import 'dart:async' show unawaited;
import 'dart:ui';
import 'package:flutter/material.dart';
import 'package:flutter/services.dart';
import 'package:flutter/foundation.dart' show kIsWeb;
import 'package:flutter_riverpod/flutter_riverpod.dart';
import 'package:go_router/go_router.dart';
import 'package:mobile_scanner/mobile_scanner.dart';
import 'package:image_picker/image_picker.dart';
import 'package:connectivity_plus/connectivity_plus.dart';
import 'package:shared_preferences/shared_preferences.dart';
import 'package:dio/dio.dart'; // Added for DioException catch

import '../../core/models/scan_result.dart';
import '../../core/services/api_service.dart';
import '../../core/services/history_service.dart';
import '../../core/services/offline_analyzer.dart';
import '../../core/utils/api_exception.dart';
import '../../core/services/threat_intel_service.dart';
import '../../core/utils/app_constants.dart';
import '../../shared/theme/app_theme.dart';
import '../../shared/widgets/scan_overlay.dart';
import '../../shared/widgets/loading_indicator.dart';
import '../../shared/widgets/security_error_widget.dart';

// ── State ─────────────────────────────────────────────────────────────────────

enum ScanState { idle, scanning, analysing, done, error, wifi }

/// Parsed fields from a WIFI: QR code.
/// Format: WIFI:S:<ssid>;T:<WPA|WEP|nopass>;P:<password>;H:<true|false>;;
class WifiInfo {
  const WifiInfo({
    required this.ssid,
    required this.password,
    required this.type,
    required this.hidden,
  });

  final String ssid;
  final String password;
  final String type;
  final bool   hidden;

  static WifiInfo parse(String raw) {
    String extract(String key) {
      final match = RegExp('$key:((?:[^;\\\\]|\\\\.)*)').firstMatch(raw);
      if (match == null) return '';
      return match
          .group(1)!
          .replaceAll(r'\\', r'\')
          .replaceAll(r'\;', ';')
          .replaceAll(r'\,', ',')
          .replaceAll(r'\"', '"');
    }

    return WifiInfo(
      ssid:     extract('S'),
      password: extract('P'),
      type:     extract('T').toUpperCase(),
      hidden:   extract('H').toLowerCase() == 'true',
    );
  }
}

class ScannerState {
  const ScannerState({
    this.state    = ScanState.idle,
    this.statusMsg = 'Point at a QR code',
    this.errorMsg,
    this.apiException,
    this.torchOn  = false,
    this.wifiInfo,
  });

  final ScanState    state;
  final String       statusMsg;
  final String?      errorMsg;
  final ApiException? apiException;
  final bool         torchOn;
  final WifiInfo?    wifiInfo;

  ScannerState copyWith({
    ScanState?    state,
    String?       statusMsg,
    String?       errorMsg,
    ApiException? apiException,
    bool?         torchOn,
    WifiInfo?     wifiInfo,
  }) =>
      ScannerState(
        state:        state        ?? this.state,
        statusMsg:    statusMsg    ?? this.statusMsg,
        errorMsg:     errorMsg     ?? this.errorMsg,
        apiException: apiException,
        torchOn:      torchOn      ?? this.torchOn,
        wifiInfo:     wifiInfo,
      );
}

final scannerStateProvider =
    StateNotifierProvider<ScannerController, ScannerState>(
        (ref) => ScannerController(ref));

// ── Controller ────────────────────────────────────────────────────────────────

class ScannerController extends StateNotifier<ScannerState> {
  ScannerController(this._ref) : super(const ScannerState());
  final Ref _ref;

  String?   _lastCode;
  DateTime? _lastAt;
  static const _debounce = Duration(seconds: 3);

  void setTorch(bool isOn) => state = state.copyWith(torchOn: isOn);
  void setStatus(String msg) => state = state.copyWith(statusMsg: msg);

  void onDetect(BarcodeCapture capture) {
    if (state.state == ScanState.analysing ||
        state.state == ScanState.scanning  ||
        state.state == ScanState.done) return;

    final value = capture.barcodes.firstOrNull?.rawValue;
    if (value == null || value.isEmpty) return;

    final now = DateTime.now();
    if (value == _lastCode &&
        _lastAt != null &&
        now.difference(_lastAt!) < _debounce) return;
    _lastCode = value;
    _lastAt   = now;

    HapticFeedback.mediumImpact();
    _analyse(value);
  }

  Future<void> analyzeDemo(String url) async => _analyse(url);

  // Helper method to execute offline fallback
  Future<void> _runOfflineFallback(String url) async {
    debugPrint('Initiating offline fallback for: $url');
    try {
      // FIX 1 & 2: Use your existing analyseOffline function and fromOffline constructor
      final offlineResult = analyseOffline(url);
      final result = ScanResult.fromOffline(offlineResult);
      
      await _ref.read(historyProvider.notifier).add(result);

      state = state.copyWith(
        state:     ScanState.done,
        statusMsg: '⚡ Backend unreachable — showing offline score…',
      );

      final prefs      = await SharedPreferences.getInstance();
      final autoLesson = prefs.getBool('autoLesson') ?? false;
      if (autoLesson && result.riskScore >= AppConstants.dangerThreshold) {
        _ref.read(_navigateProvider)?.call('/lesson', extra: result);
      } else {
        _ref.read(_navigateProvider)?.call('/preview', extra: result);
      }
    } catch (offlineError) {
      debugPrint('Offline engine failure: $offlineError');
      state = state.copyWith(
        state:     ScanState.error,
        errorMsg:  'Analysis failed entirely. Please try again.',
        statusMsg: 'Analysis failed — tap to retry',
      );
    }
  }

  Future<void> _analyse(String rawUrl) async {
    final lower = rawUrl.toLowerCase();

    // ── 1. WiFi QR ───────────────────────────────────────────────────────────
    if (lower.startsWith('wifi:')) {
      state = state.copyWith(
        state:     ScanState.wifi,
        wifiInfo:  WifiInfo.parse(rawUrl),
        statusMsg: '📶 WiFi QR detected',
      );
      return;
    }

    // ── 2. Other non-URL schemas ─────────────────────────────────────────────
    const nonUrlLabels = {
      'begin:vcard': '👤 Contact card — nothing to analyse.',
      'tel:':        '📞 Phone number — nothing to analyse.',
      'mailto:':     '✉️  Email address — nothing to analyse.',
      'sms:':        '💬 SMS code — nothing to analyse.',
    };
    for (final entry in nonUrlLabels.entries) {
      if (lower.startsWith(entry.key)) {
        state = state.copyWith(
          state:     ScanState.error,
          errorMsg:  entry.value,
          statusMsg: 'Not a web link — tap to retry',
        );
        return;
      }
    }

    // ── 3. Normalise scheme ──────────────────────────────────────────────────
    final url = (lower.startsWith('http://') || lower.startsWith('https://'))
        ? rawUrl
        : 'https://$rawUrl';

    // ── 4. Initial state ─────────────────────────────────────────────────────
    state = state.copyWith(
      state:     ScanState.analysing,
      statusMsg: '⚡ Running analysis…',
    );

    // ── 5. Connectivity check ────────────────────────────────────────────────
    final connectivity = await Connectivity().checkConnectivity();
    final isOffline    = connectivity.every((r) => r == ConnectivityResult.none);

    if (isOffline) {
      unawaited(_runOfflineFallback(url));
      return;
    }

    // ── 6. Online Analysis with Robust Fallback ──────────────────────────────
    try {
      final result = await _ref.read(apiServiceProvider).analyseUrl(url);
      
      // FIX 3: Removed invalid `result.error` check here. 
      // Network failures are handled by the catch blocks below.
      
      await _ref.read(historyProvider.notifier).add(result);

      state = state.copyWith(
        state:     ScanState.done,
        statusMsg: '✓ Analysis complete — opening results…',
      );

      final prefs      = await SharedPreferences.getInstance();
      final autoLesson = prefs.getBool('autoLesson') ?? false;

      // CB-4 + LG-2: fire VT check in background after successful scan.
      // runVtCheck() resets vtResultProvider/vtLoadingProvider internally.
      unawaited(runVtCheck(url, _ref));

      if (autoLesson && result.riskScore >= AppConstants.dangerThreshold) {
        _ref.read(_navigateProvider)?.call('/lesson', extra: result);
      } else {
        _ref.read(_navigateProvider)?.call('/preview', extra: result);
      }

    } on DioException catch (e) {
      debugPrint('Backend unreachable (Dio): $e');
      unawaited(_runOfflineFallback(url));
    } on ApiException catch (e) {
      debugPrint('Backend unreachable (Api): $e');
      unawaited(_runOfflineFallback(url));
    } catch (e) {
      debugPrint('Backend unreachable (General): $e');
      unawaited(_runOfflineFallback(url));
    }
  }

  Future<void> scanFromGallery() async {
    final image = await ImagePicker().pickImage(source: ImageSource.gallery);
    if (image == null) return;

    state = state.copyWith(
        state: ScanState.scanning, statusMsg: '🔍 Analysing image...');

    if (kIsWeb) {
      final bytes = await image.readAsBytes();
      try {
        final results = await _ref.read(apiServiceProvider).scanImage(
          bytes,
          image.name.isNotEmpty ? image.name : 'upload.png',
        );
        if (results.isEmpty) {
          state = state.copyWith(
            state:     ScanState.error,
            errorMsg:  'No QR code found in the selected image.',
            statusMsg: 'Point at a QR code',
          );
          return;
        }
        
        // FIX: Directly use the fully processed result from the backend 
        // to avoid a redundant API call and duplicate AI quota usage.
        final result = results.first;
        await _ref.read(historyProvider.notifier).add(result);
        
        state = state.copyWith(
          state:     ScanState.done,
          statusMsg: '✓ Analysis complete — opening results…',
        );

        final prefs      = await SharedPreferences.getInstance();
        final autoLesson = prefs.getBool('autoLesson') ?? false;

        // CB-4 + LG-2: VT check for gallery uploads.
        unawaited(runVtCheck(
          result.resolvedUrl.isNotEmpty ? result.resolvedUrl : result.url,
          _ref,
        ));

        if (autoLesson && result.riskScore >= AppConstants.dangerThreshold) {
          _ref.read(_navigateProvider)?.call('/lesson', extra: result);
        } else {
          _ref.read(_navigateProvider)?.call('/preview', extra: result);
        }

      } on ApiException catch (e) {
        state = state.copyWith(
          state:        ScanState.error,
          apiException: e,
          statusMsg:    'Image scan failed — tap to retry',
        );
      } catch (e) {
        // CB-6: image.readAsBytes(), historyProvider.add(), or navigation
        // can throw non-ApiException errors — leaves state at scanning/done
        // forever without this general catch.
        debugPrint('Gallery web scan unexpected error: $e');
        state = state.copyWith(
          state:    ScanState.error,
          errorMsg: 'Image scan failed. Please try again.',
          statusMsg: 'Point at a QR code',
        );
      }
      return;
    }

    final controller = MobileScannerController(
      formats: [BarcodeFormat.qrCode], // CB-7: main camera uses QR-only; gallery must match
    );
    try {
      final capture = await controller.analyzeImage(image.path);
      if (capture != null && capture.barcodes.isNotEmpty) {
        final code = capture.barcodes.first.rawValue;
        if (code != null) {
          HapticFeedback.mediumImpact();
          await _analyse(code);
        }
      } else {
        state = state.copyWith(
            state:     ScanState.error,
            errorMsg:  'No QR code found in the selected image.',
            statusMsg: 'Point at a QR code');
      }
    } catch (e) {
      state = state.copyWith(
          state:     ScanState.error,
          errorMsg:  'Gallery scan failed: ${e.toString()}',
          statusMsg: 'Point at a QR code');
    } finally {
      controller.dispose();
    }
  }

  void reset() {
    _lastCode = null;
    state     = const ScannerState();
  }
}

final _navigateProvider =
    StateProvider<void Function(String, {Object? extra})?>((ref) => null);

// ── Screen ────────────────────────────────────────────────────────────────────

class ScannerScreen extends ConsumerStatefulWidget {
  const ScannerScreen({super.key});
  @override
  ConsumerState<ScannerScreen> createState() => _ScannerScreenState();
}

class _ScannerScreenState extends ConsumerState<ScannerScreen>
    with WidgetsBindingObserver {
  late final MobileScannerController _cam;
  bool _isCameraActive = false;

  @override
  void initState() {
    super.initState();
    WidgetsBinding.instance.addObserver(this);
    _cam = MobileScannerController(
      autoStart:      false,
      detectionSpeed: DetectionSpeed.normal,
      facing:         CameraFacing.back,
      formats:        [BarcodeFormat.qrCode],
    );
    WidgetsBinding.instance.addPostFrameCallback((_) {
      ref.read(_navigateProvider.notifier).state = (path, {extra}) async {
        if (!mounted) return;
        try {
          await context.push(path, extra: extra);
        } catch (e) {
          // CB-3: GoRouter can throw mid-animation (e.g. demo sheet dismiss
          // race). Without this catch, reset() is never called and the
          // QGLoader spinner shows permanently with no recovery path.
          debugPrint('[Nav] context.push failed: $e');
        } finally {
          if (mounted) ref.read(scannerStateProvider.notifier).reset();
        }
      };
      _startCamera();
    });
  }

  @override
  void didChangeAppLifecycleState(AppLifecycleState state) {
    if (state == AppLifecycleState.resumed) {
      final scanState = ref.read(scannerStateProvider).state;
      if (scanState == ScanState.idle || scanState == ScanState.error) {
        _startCamera();
      }
    } else {
      _stopCamera();
    }
  }

  Future<void> _startCamera() async {
    if (_isCameraActive || !mounted) return;
    try {
      await _cam.start();
      if (!mounted) return;
      _isCameraActive = true;
      ref.read(scannerStateProvider.notifier).setStatus('Point at a QR code');
    } on MobileScannerException catch (e) {
      _isCameraActive = false;
      debugPrint('[Camera] start failed: ${e.errorCode}');
      if (!mounted) return;
      ref.read(scannerStateProvider.notifier).setStatus(
        e.errorCode == MobileScannerErrorCode.permissionDenied
            ? 'Camera permission denied — allow it and tap Retry'
            : 'Camera failed to start — tap Retry',
      );
    } catch (e) {
      _isCameraActive = false;
      debugPrint('[Camera] start failed: $e');
      if (!mounted) return;
      ref.read(scannerStateProvider.notifier).setStatus(
        'Camera failed to start — tap Retry',
      );
    }
  }

  void _stopCamera() {
    if (_isCameraActive) {
      _cam.stop();
      _isCameraActive = false;
    }
  }

  @override
  void dispose() {
    WidgetsBinding.instance.removeObserver(this);
    _stopCamera();
    _cam.dispose();
    super.dispose();
  }

  void _showDemoMenu(BuildContext context) {
    final demos = [
      {
        'title':    '🍎 1. Apple Punycode (False UI)',
        'url':      'https://xn--pple-43d.com/login',
        'subtitle': 'Tests homograph attack detection',
      },
      {
        'title':    '🔀 2. Nested Shorteners -> IP',
        'url':      'https://tinyurl.com/ydshc39r',
        'subtitle': 'Tests unrolling & IP literal detection',
      },
      {
        'title':    '🚨 3. Zero-Day Infrastructure',
        'url':      'https://broccar.tryorder.net/menu',
        'subtitle': 'Tests global reputation banner',
      },
      {
        'title':    '✅ 4. Safe URL',
        'url':      'https://docs.google.com/',
        'subtitle': 'Tests false-positive baseline',
      },
    ];

    // CB-2: Changed sheet type from void to String so the selected URL is
    // returned via Navigator.pop(ctx, url). analyzeDemo() is called in
    // .then() which fires only AFTER the sheet's dismiss animation Future
    // resolves — guaranteeing the Navigator is idle before context.push.
    // The previous pattern (pop + analyzeDemo synchronously) caused GoRouter
    // to drop context.push('/preview') when called mid-animation on fast
    // backends, leaving the spinner permanently stuck.
    showModalBottomSheet<String>(
      context: context,
      backgroundColor: const Color(0xFF1A1B26),
      shape: const RoundedRectangleBorder(
        borderRadius: BorderRadius.vertical(top: Radius.circular(20)),
      ),
      builder: (ctx) => SafeArea(
        child: Column(
          mainAxisSize: MainAxisSize.min,
          children: [
            const Padding(
              padding: EdgeInsets.all(16.0),
              child: Text(
                '🧪 Presentation Demo Mode',
                style: TextStyle(
                    color:      Colors.white,
                    fontSize:   18,
                    fontWeight: FontWeight.bold),
              ),
            ),
            ...demos.map((demo) => ListTile(
                  title:    Text(demo['title']!,
                      style: const TextStyle(color: Colors.white)),
                  subtitle: Text(demo['subtitle']!,
                      style: const TextStyle(color: Colors.grey)),
                  trailing: const Icon(Icons.arrow_forward_ios,
                      color: Colors.cyan, size: 16),
                  onTap: () => Navigator.pop(ctx, demo['url']),
                )),
          ],
        ),
      ),
    ).then((url) {
      // Sheet's dismiss animation is fully complete by the time .then()
      // fires — safe to push a new route without a Navigator conflict.
      if (url != null && url.isNotEmpty) {
        ref.read(scannerStateProvider.notifier).analyzeDemo(url);
      }
    });
  }

  @override
  Widget build(BuildContext context) {
    final scanState = ref.watch(scannerStateProvider);
    // CB-5: ScanState.scanning added — gallery upload (5-15s on web)
    // set this state but showed no spinner (camera stopped, screen frozen).
    final isLoading = scanState.state == ScanState.analysing ||
                      scanState.state == ScanState.scanning  ||
                      scanState.state == ScanState.done;
    final hasError  = scanState.apiException != null || scanState.errorMsg != null;

    ref.listen<ScannerState>(scannerStateProvider, (previous, next) {
      if (previous?.state != next.state) {
        if (next.state == ScanState.scanning ||
            next.state == ScanState.wifi) {
          _stopCamera();
        }
        if (next.state == ScanState.idle) {
          _startCamera();
        }
      }

      if (next.state == ScanState.wifi && next.wifiInfo != null) {
        showModalBottomSheet<void>(
          context: context,
          backgroundColor: const Color(0xFF1A1B26),
          shape: const RoundedRectangleBorder(
            borderRadius: BorderRadius.vertical(top: Radius.circular(20)),
          ),
          builder: (_) => _WifiSheet(info: next.wifiInfo!),
        ).whenComplete(
            () => ref.read(scannerStateProvider.notifier).reset());
      }
    });

    return Scaffold(
      backgroundColor: AppColors.void_bg,
      body: Stack(
        fit: StackFit.expand,
        children: [
          Positioned.fill(
            child: ImageFiltered(
              imageFilter: ImageFilter.blur(
                sigmaX: hasError ? 2 : 0,
                sigmaY: hasError ? 2 : 0,
              ),
              child: MobileScanner(
                controller: _cam,
                onDetect:   ref.read(scannerStateProvider.notifier).onDetect,
                errorBuilder: (context, error, child) {
                  final denied = error.errorCode ==
                      MobileScannerErrorCode.permissionDenied;
                  return ColoredBox(
                    color: Colors.black,
                    child: Center(
                      child: Padding(
                        padding: const EdgeInsets.all(24),
                        child: Column(
                          mainAxisSize: MainAxisSize.min,
                          children: [
                            const Icon(Icons.no_photography_rounded,
                                size: 44, color: Colors.white70),
                            const SizedBox(height: 12),
                            Text(
                              denied
                                  ? 'Camera permission denied'
                                  : 'Camera could not start',
                              textAlign: TextAlign.center,
                              style: const TextStyle(
                                color:      Colors.white,
                                fontSize:   15,
                                fontWeight: FontWeight.w600,
                              ),
                            ),
                            const SizedBox(height: 6),
                            Text(
                              denied
                                  ? 'Allow camera access for this site, then tap Retry.'
                                  : 'Close other apps using the camera, then tap Retry.',
                              textAlign: TextAlign.center,
                              style: const TextStyle(
                                color:    Colors.white54,
                                fontSize: 12,
                              ),
                            ),
                            const SizedBox(height: 16),
                            ElevatedButton(
                              onPressed: _startCamera,
                              child: const Text('Retry camera'),
                            ),
                          ],
                        ),
                      ),
                    ),
                  );
                },
              ),
            ),
          ),
          if (!isLoading && !hasError)
            const Positioned.fill(
              child: IgnorePointer(child: ScanOverlay()),
            ),
          if (!hasError)
            SafeArea(
              child: Column(
                children: [
                  Padding(
                    padding: const EdgeInsets.symmetric(
                        horizontal: 16, vertical: 8),
                    child: Row(
                      children: [
                        GestureDetector(
                          onTap: () => _showArchitectDialog(context),
                          child: const _TopChip(
                              icon:  '🛡',
                              label: 'Quishing Guard',
                              color: AppColors.arc),
                        ),
                        const Spacer(),
                        if (!kIsWeb) ...[
                          _IconBtn(
                            icon:   Icons.flash_on_rounded,
                            active: scanState.torchOn,
                            onTap:  () async {
                              await _cam.toggleTorch();
                              ref
                                  .read(scannerStateProvider.notifier)
                                  .setTorch(!scanState.torchOn);
                            },
                          ),
                          const SizedBox(width: 8),
                        ],
                        _IconBtn(
                            icon:  Icons.settings_rounded,
                            onTap: () => context.push('/settings')),
                      ],
                    ),
                  ),
                  const SizedBox(height: 8),
                  Text(
                    AppConstants.tagline,
                    style: TextStyle(
                      fontSize:      13,
                      fontWeight:    FontWeight.w300,
                      letterSpacing: 1.5,
                      color:         AppColors.textColor.withValues(alpha: 0.6),
                      fontStyle:     FontStyle.italic,
                      shadows: [
                        Shadow(
                            blurRadius: 8,
                            color: Colors.black.withValues(alpha: 0.8))
                      ],
                    ),
                  ),
                ],
              ),
            ),
          if (!hasError)
            Positioned(
              left:   0,
              right:  0,
              bottom: 0,
              child: SafeArea(
                child: Container(
                  padding: const EdgeInsets.fromLTRB(16, 14, 16, 16),
                  decoration: BoxDecoration(
                    gradient: LinearGradient(
                      begin:  Alignment.bottomCenter,
                      end:    Alignment.topCenter,
                      colors: [
                        AppColors.void_bg,
                        AppColors.void_bg.withValues(alpha: 0),
                      ],
                    ),
                  ),
                  child: Column(
                    mainAxisSize: MainAxisSize.min,
                    children: [
                      Container(
                        padding: const EdgeInsets.symmetric(
                            horizontal: 14, vertical: 8),
                        decoration: BoxDecoration(
                          color:        AppColors.panel.withValues(alpha: .9),
                          borderRadius: BorderRadius.circular(8),
                          border:       Border.all(color: AppColors.rim),
                        ),
                        child: Row(
                          mainAxisSize: MainAxisSize.min,
                          children: [
                            const Icon(Icons.qr_code_scanner_rounded,
                                size: 14, color: AppColors.arc),
                            const SizedBox(width: 8),
                            Text(scanState.statusMsg,
                                style: const TextStyle(
                                    fontFamily: 'monospace',
                                    fontSize:   11,
                                    color:      AppColors.arc)),
                          ],
                        ),
                      ),
                      const SizedBox(height: 14),
                      Row(
                        children: [
                          Expanded(
                            child: _CtrlBtn(
                              icon:  '🖼',
                              label: 'Gallery',
                              onTap: ref
                                  .read(scannerStateProvider.notifier)
                                  .scanFromGallery,
                            ),
                          ),
                          const SizedBox(width: 10),
                          Expanded(
                            child: _CtrlBtn(
                              icon:  '📋',
                              label: 'History',
                              onTap: () => context.push('/history'),
                            ),
                          ),
                          const SizedBox(width: 10),
                          Expanded(
                            child: _CtrlBtn(
                              icon:      '▶',
                              label:     'Demos',
                              onTap:     () => _showDemoMenu(context),
                              highlight: true,
                            ),
                          ),
                        ],
                      ),
                      const SizedBox(height: 16),
                      Padding(
                        padding: const EdgeInsets.symmetric(horizontal: 16),
                        child: Row(
                          mainAxisAlignment: MainAxisAlignment.center,
                          children: [
                            const Icon(Icons.code_rounded,
                                size: 12, color: AppColors.muted),
                            const SizedBox(width: 4),
                            Flexible(
                              child: Text(
                                '<\\Engineered by Mohamed Abdelfattah | Graduation Project 2026/>',
                                textAlign:  TextAlign.center,
                                style: TextStyle(
                                  fontFamily:    'monospace',
                                  fontSize:      9,
                                  color:         AppColors.muted.withValues(alpha: 0.7),
                                  letterSpacing: 0.5,
                                ),
                              ),
                            ),
                          ],
                        ),
                      ),
                    ],
                  ),
                ),
              ),
            ),
          if (isLoading) const Positioned.fill(child: QGLoader()),
          if (hasError && scanState.apiException != null)
            Positioned.fill(
              child: SecurityErrorWidget(
                exception: scanState.apiException!,
                onRetry: () =>
                    ref.read(scannerStateProvider.notifier).reset(),
              ),
            ),
          if (hasError && scanState.apiException == null)
            Center(
              child: Column(
                mainAxisSize: MainAxisSize.min,
                children: [
                  Text(scanState.errorMsg ?? 'Unknown Error', 
                       style: const TextStyle(color: Colors.white)),
                  TextButton(
                    onPressed: () => ref.read(scannerStateProvider.notifier).reset(),
                    child: const Text('Retry'),
                  )
                ],
              ),
            )
        ],
      ),
    );
  }

  void _showArchitectDialog(BuildContext context) {
    showDialog(
      context: context,
      builder: (context) => AlertDialog(
        backgroundColor: AppColors.panel,
        title: const Text('🛡 System Architect',
            style: TextStyle(color: AppColors.arc)),
        content: Text(
          // LG-4: removed const — string now references AppConstants.appVersion
          'Quishing Guard v${AppConstants.appVersion}\n\n'
          'Designed, developed, and engineered entirely by Mohamed Abdelfattah '
          'for the 2026 Graduation Project.\n\n'
          'Core Tech: Flutter, Python, Shannon Entropy Heuristics, '
          'Punycode & Homograph Detection.',
          style: const TextStyle(color: Colors.white, height: 1.5),
        ),
        actions: [
          TextButton(
            onPressed: () => Navigator.pop(context),
            child: const Text('Acknowledge',
                style: TextStyle(color: AppColors.amber)),
          ),
        ],
      ),
    );
  }
}

class _TopChip extends StatelessWidget {
  final String icon, label;
  final Color  color;
  const _TopChip(
      {required this.icon, required this.label, required this.color});

  @override
  Widget build(BuildContext context) => Container(
        padding: const EdgeInsets.symmetric(horizontal: 10, vertical: 6),
        decoration: BoxDecoration(
            color:        color.withValues(alpha: .1),
            borderRadius: BorderRadius.circular(20),
            border:       Border.all(color: color.withValues(alpha: .3))),
        child: Row(mainAxisSize: MainAxisSize.min, children: [
          Text(icon, style: const TextStyle(fontSize: 13)),
          const SizedBox(width: 6),
          Text(label,
              style: TextStyle(
                  fontFamily:  'monospace',
                  fontSize:    12,
                  fontWeight:  FontWeight.w700,
                  color:       color)),
        ]),
      );
}

class _IconBtn extends StatelessWidget {
  final IconData     icon;
  final VoidCallback onTap;
  final bool         active;
  const _IconBtn(
      {required this.icon, required this.onTap, this.active = false});

  @override
  Widget build(BuildContext context) => GestureDetector(
        onTap: onTap,
        child: Container(
          padding: const EdgeInsets.all(8),
          decoration: BoxDecoration(
              color: active
                  ? AppColors.amber.withValues(alpha: .15)
                  : AppColors.panel.withValues(alpha: .8),
              shape:  BoxShape.circle,
              border: Border.all(
                  color: active
                      ? AppColors.amber.withValues(alpha: .4)
                      : AppColors.rim)),
          child: Icon(icon,
              size:  18,
              color: active ? AppColors.amber : AppColors.muted),
        ),
      );
}

class _CtrlBtn extends StatelessWidget {
  final String       icon, label;
  final VoidCallback onTap;
  final bool         highlight;
  const _CtrlBtn({
    required this.icon,
    required this.label,
    required this.onTap,
    this.highlight = false,
  });

  @override
  Widget build(BuildContext context) => GestureDetector(
        onTap: onTap,
        child: Container(
          padding: const EdgeInsets.symmetric(vertical: 12),
          decoration: BoxDecoration(
              color: highlight
                  ? AppColors.arc.withValues(alpha: .1)
                  : AppColors.panel.withValues(alpha: .9),
              borderRadius: BorderRadius.circular(10),
              border: Border.all(
                  color: highlight
                      ? AppColors.arc.withValues(alpha: .35)
                      : AppColors.rim)),
          child: Column(children: [
            Text(icon, style: const TextStyle(fontSize: 18)),
            const SizedBox(height: 4),
            Text(label,
                style: TextStyle(
                    fontFamily:    'monospace',
                    fontSize:      10,
                    color:         highlight ? AppColors.arc : AppColors.muted,
                    letterSpacing: 0.5)),
          ]),
        ),
      );
}

class _WifiSheet extends StatefulWidget {
  const _WifiSheet({required this.info});
  final WifiInfo info;

  @override
  State<_WifiSheet> createState() => _WifiSheetState();
}

class _WifiSheetState extends State<_WifiSheet> {
  bool _passwordVisible = false;

  @override
  Widget build(BuildContext context) {
    final info        = widget.info;
    final hasPassword = info.password.isNotEmpty;

    return SafeArea(
      child: Padding(
        padding: const EdgeInsets.fromLTRB(24, 20, 24, 24),
        child: Column(
          mainAxisSize:       MainAxisSize.min,
          crossAxisAlignment: CrossAxisAlignment.start,
          children: [
            Row(children: [
              Container(
                padding: const EdgeInsets.all(10),
                decoration: BoxDecoration(
                  color:        AppColors.arc.withValues(alpha: .12),
                  borderRadius: BorderRadius.circular(12),
                ),
                child: const Text('📶', style: TextStyle(fontSize: 22)),
              ),
              const SizedBox(width: 12),
              Expanded(
                child: Column(
                  crossAxisAlignment: CrossAxisAlignment.start,
                  children: [
                    const Text('WiFi Network',
                        style: TextStyle(
                            color:      Colors.white,
                            fontSize:   18,
                            fontWeight: FontWeight.bold)),
                    Text(
                      info.hidden ? 'Hidden network' : 'Visible network',
                      style:
                          TextStyle(color: Colors.grey.shade500, fontSize: 12),
                    ),
                  ],
                ),
              ),
            ]),
            const SizedBox(height: 20),
            const Divider(color: Color(0xFF2A2B36)),
            const SizedBox(height: 16),
            _WifiRow(label: 'Network Name', value: info.ssid, copyable: true),
            const SizedBox(height: 12),
            _WifiRow(
                label: 'Security',
                value: info.type.isEmpty ? 'None' : info.type),
            if (hasPassword) ...[
              const SizedBox(height: 12),
              _WifiRow(
                label:              'Password',
                value:              info.password,
                copyable:           true,
                obscured:           !_passwordVisible,
                onToggleVisibility: () =>
                    setState(() => _passwordVisible = !_passwordVisible),
                visibilityOn:       _passwordVisible,
              ),
            ] else ...[
              const SizedBox(height: 12),
              _WifiRow(label: 'Password', value: 'No password required'),
            ],
            const SizedBox(height: 24),
            if (hasPassword)
              SizedBox(
                width: double.infinity,
                child: TextButton.icon(
                  style: TextButton.styleFrom(
                    backgroundColor: AppColors.arc.withValues(alpha: .12),
                    foregroundColor: AppColors.arc,
                    padding: const EdgeInsets.symmetric(vertical: 14),
                    shape: RoundedRectangleBorder(
                        borderRadius: BorderRadius.circular(10)),
                  ),
                  icon:  const Icon(Icons.copy_all_rounded, size: 18),
                  label: const Text('Copy Password',
                      style: TextStyle(fontFamily: 'monospace')),
                  onPressed: () {
                    Clipboard.setData(ClipboardData(text: info.password));
                    ScaffoldMessenger.of(context).showSnackBar(
                      const SnackBar(
                        content:  Text('✓ Password copied to clipboard'),
                        duration: Duration(seconds: 2),
                      ),
                    );
                  },
                ),
              ),
          ],
        ),
      ),
    );
  }
}

class _WifiRow extends StatelessWidget {
  const _WifiRow({
    required this.label,
    required this.value,
    this.copyable           = false,
    this.obscured           = false,
    this.onToggleVisibility,
    this.visibilityOn       = false,
  });

  final String       label;
  final String       value;
  final bool         copyable;
  final bool         obscured;
  final VoidCallback? onToggleVisibility;
  final bool         visibilityOn;

  @override
  Widget build(BuildContext context) {
    final displayValue =
        obscured ? '•' * value.length.clamp(0, 20) : value;

    return Row(
      crossAxisAlignment: CrossAxisAlignment.center,
      children: [
        SizedBox(
          width: 110,
          child: Text(label,
              style:
                  TextStyle(color: Colors.grey.shade500, fontSize: 13)),
        ),
        Expanded(
          child: Text(
            displayValue,
            style: const TextStyle(
                color:      Colors.white,
                fontWeight: FontWeight.w600,
                fontSize:   13),
            overflow: TextOverflow.ellipsis,
          ),
        ),
        if (onToggleVisibility != null)
          GestureDetector(
            onTap: onToggleVisibility,
            child: Padding(
              padding: const EdgeInsets.only(left: 8),
              child: Icon(
                visibilityOn
                    ? Icons.visibility_off_rounded
                    : Icons.visibility_rounded,
                size:  16,
                color: Colors.grey.shade500,
              ),
            ),
          ),
        if (copyable)
          GestureDetector(
            onTap: () {
              Clipboard.setData(ClipboardData(text: value));
              ScaffoldMessenger.of(context).showSnackBar(
                SnackBar(
                  content:  Text('✓ $label copied'),
                  duration: const Duration(seconds: 2),
                ),
              );
            },
            child: Padding(
              padding: const EdgeInsets.only(left: 8),
              child: Icon(Icons.copy_rounded,
                  size:  15,
                  color: AppColors.arc.withValues(alpha: .8)),
            ),
          ),
      ],
    );
  }
}
