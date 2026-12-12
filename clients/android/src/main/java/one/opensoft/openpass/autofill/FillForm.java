package one.opensoft.openpass.autofill;

import android.app.assist.AssistStructure;
import android.content.ComponentName;
import android.view.View;
import android.view.autofill.AutofillId;

import java.util.ArrayDeque;
import java.util.Arrays;

record FillForm(ComponentName activity, AutofillId username, AutofillId password) {
    private static final int MAX_NODES = 2048;

    static FillForm inspect(AssistStructure structure, String approvedPackage) {
        if (structure == null) return null;
        ComponentName activity = structure.getActivityComponent();
        if (activity == null || !approvedPackage.equals(activity.getPackageName()) ||
                structure.getWindowNodeCount() != 1) return null;

        var nodes = new ArrayDeque<AssistStructure.ViewNode>();
        nodes.add(structure.getWindowNodeAt(0).getRootViewNode());
        int visited = 0;
        AutofillId username = null;
        AutofillId password = null;

        while (!nodes.isEmpty()) {
            var node = nodes.removeFirst();
            int children = node.getChildCount();
            if (++visited + nodes.size() + children > MAX_NODES || node.getWebDomain() != null ||
                    node.getHtmlInfo() != null || "android.webkit.WebView".equals(node.getClassName())) return null;

            String[] hints = node.getAutofillHints();
            if (hints != null && node.getAutofillType() == View.AUTOFILL_TYPE_TEXT) {
                var tags = Arrays.asList(hints);
                if (tags.contains(View.AUTOFILL_HINT_USERNAME)) {
                    if (username != null || node.getAutofillId() == null) return null;
                    username = node.getAutofillId();
                }
                if (tags.contains(View.AUTOFILL_HINT_PASSWORD)) {
                    if (password != null || node.getAutofillId() == null) return null;
                    password = node.getAutofillId();
                }
            }
            for (int index = 0; index < children; index++) nodes.add(node.getChildAt(index));
        }

        return username == null || password == null || username.equals(password)
                ? null : new FillForm(activity, username, password);
    }
}
