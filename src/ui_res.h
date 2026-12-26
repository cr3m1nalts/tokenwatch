#ifndef TW_UI_RES_H
#define TW_UI_RES_H

/* Resource ids shared by ui.rc and ui.c. Page order is set in ui.c (TAB_*). */

#define IDD_MAIN         100
#define IDD_TAB_RULES    101
#define IDD_TAB_HISTORY  102
#define IDD_TAB_ALERTS   103
#define IDD_TAB_ABOUT    104
#define IDD_ALLOW_CONFIRM 105
#define IDD_TAB_STATUS   106
#define IDD_MESSAGE      107
#define IDD_LANG         108

#define IDI_APP                1
#define IDI_TRAY_NORMAL_LIGHT  10
#define IDI_TRAY_NORMAL_DARK   11
#define IDI_TRAY_UYARI_LIGHT   12
#define IDI_TRAY_UYARI_DARK    13
#define IDI_TRAY_KISITLI_LIGHT 14
#define IDI_TRAY_KISITLI_DARK  15

#define IDC_NAV          201

#define IDC_ABOUT_SOURCE  303
#define IDC_ABOUT_LICENSE 305
#define IDC_ABOUT_LOG     306 /* tail of tokenwatch.log, read-only */
#define IDC_ABOUT_COPY    307

#define IDC_ALERT_LIST   400
#define IDC_ALERT_DETAIL 401
#define IDC_ALERT_OPEN   402
#define IDC_ALERT_ALLOW  403
#define IDC_ALERT_READ   404

#define IDC_CONFIRM_TEXT 410
#define IDC_CONFIRM_EXE  411
#define IDC_MSG_TEXT     412
#define IDC_CONFIRM_LABEL 414
#define IDC_CONFIRM_SIGNER 415 /* DLL alert: also trust the DLL's signer for the rule */
#define IDC_CONFIRM_ENTER 413 /* default id of the confirm dialog: Enter acts on the focused button */

#define IDC_LANG_TEXT    416
#define IDC_LANG_TR      417
#define IDC_LANG_EN      418

#define IDC_HIST_FILTER  420
#define IDC_HIST_WEEK    421
#define IDC_HIST_LIST    422

#define IDC_RULES_ALLOW_LIST  431
#define IDC_RULES_LIST        433
#define IDC_RULES_RAWDISK     434

/* Durum: owner-drawn unread alert rows (IDC_STATUS_ROW0 + i) and the "+N uyarı daha" link. */
#define IDC_STATUS_ROW0  500
#define IDC_STATUS_ROW1  501
#define IDC_STATUS_ROW2  502
#define IDC_STATUS_ROW3  503
#define IDC_STATUS_ROW4  504
#define IDC_STATUS_MORE  505
#define IDC_STATUS_DECOY 506 /* "Kur" / "Kaldır" on the decoy monitoring row */
#define IDC_STATUS_AUTOSTART 507 /* "Aç" / "Kapat" on the start at logon row */
#define IDC_STATUS_LANG  508 /* the other language's name on the language row */

#endif
