import com.android.apksig.ApkSigner;
import com.android.apksig.ApkVerifier;
import java.io.File;
import java.io.FileInputStream;
import java.security.KeyStore;
import java.security.PrivateKey;
import java.security.cert.X509Certificate;
import java.util.Collections;

/** Sign an APK with a key from a JKS/PKCS12 keystore using the apksig library, then verify it. */
public class LabSign {
    public static void main(String[] a) throws Exception {
        if (a.length != 6) {
            System.err.println("usage: LabSign <keystore> <storepass> <alias> <minSdk> <in.apk> <out.apk>");
            System.exit(2);
        }
        KeyStore ks = KeyStore.getInstance(KeyStore.getDefaultType());
        try (FileInputStream in = new FileInputStream(a[0])) { ks.load(in, a[1].toCharArray()); }
        PrivateKey key = (PrivateKey) ks.getKey(a[2], a[1].toCharArray());
        X509Certificate cert = (X509Certificate) ks.getCertificate(a[2]);
        ApkSigner.SignerConfig sc = new ApkSigner.SignerConfig.Builder("twinproof", key, Collections.singletonList(cert)).build();
        int minSdk = Integer.parseInt(a[3]);
        new ApkSigner.Builder(Collections.singletonList(sc))
                .setInputApk(new File(a[4])).setOutputApk(new File(a[5]))
                .setMinSdkVersion(minSdk).setV1SigningEnabled(false).setV2SigningEnabled(true).setV3SigningEnabled(true)
                .build().sign();
        ApkVerifier.Result r = new ApkVerifier.Builder(new File(a[5])).setMinCheckedPlatformVersion(minSdk).build().verify();
        System.out.println("verified=" + r.isVerified() + " v2=" + r.isVerifiedUsingV2Scheme() + " v3=" + r.isVerifiedUsingV3Scheme());
        for (ApkVerifier.IssueWithParams e : r.getErrors()) System.out.println("ERROR " + e);
        for (ApkVerifier.IssueWithParams w : r.getWarnings()) System.out.println("WARNING " + w);
        if (!r.isVerified()) System.exit(1);
    }
}
