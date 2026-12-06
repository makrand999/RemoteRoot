package top.niunaijun.blackbox.core.system.pm.installer;

import android.content.ContentResolver;
import android.content.Intent;
import android.content.UriPermission;

import java.util.List;

import top.niunaijun.blackbox.BlackBoxCore;
import top.niunaijun.blackbox.core.env.BEnvironment;
import top.niunaijun.blackbox.core.system.accounts.BAccountManagerService;
import top.niunaijun.blackbox.core.system.pm.BPackageSettings;
import top.niunaijun.blackbox.entity.pm.InstallOption;
import top.niunaijun.blackbox.utils.FileUtils;
import top.niunaijun.blackbox.utils.Slog;


public class RemoveUserExecutor implements Executor {
    private static final String TAG = "RemoveUserExecutor";

    @Override
    public int exec(BPackageSettings ps, InstallOption option, int userId) {
        String packageName = ps.pkg.packageName;

        FileUtils.deleteDir(BEnvironment.getDataDir(packageName, userId));
        FileUtils.deleteDir(BEnvironment.getDeDataDir(packageName, userId));
        FileUtils.deleteDir(BEnvironment.getExternalDataDir(packageName, userId));
        BAccountManagerService.get().removeAccountsForPackage(packageName, userId);
        releasePersistedUriPermissions();
        return 0;
    }

    private static void releasePersistedUriPermissions() {
        try {
            ContentResolver resolver = BlackBoxCore.getContext().getContentResolver();
            List<UriPermission> permissions = resolver.getPersistedUriPermissions();
            if (permissions == null || permissions.isEmpty()) {
                return;
            }
            for (UriPermission permission : permissions) {
                int flags = 0;
                if (permission.isReadPermission()) {
                    flags |= Intent.FLAG_GRANT_READ_URI_PERMISSION;
                }
                if (permission.isWritePermission()) {
                    flags |= Intent.FLAG_GRANT_WRITE_URI_PERMISSION;
                }
                if (flags == 0) {
                    flags = Intent.FLAG_GRANT_READ_URI_PERMISSION | Intent.FLAG_GRANT_WRITE_URI_PERMISSION;
                }
                try {
                    resolver.releasePersistableUriPermission(permission.getUri(), flags);
                    Slog.d(TAG, "Released persisted URI permission: " + permission.getUri());
                } catch (Throwable t) {
                    Slog.w(TAG, "Failed to release persisted URI permission: " + permission.getUri(), t);
                }
            }
        } catch (Throwable t) {
            Slog.w(TAG, "Failed to enumerate persisted URI permissions", t);
        }
    }
}
