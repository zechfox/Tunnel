import bb.cascades 1.4
import bb.system 1.2
import bb.shared 1.0

/*
 * ShareSheet - send a file to a Tailscale device by Taildrop (docs/TAILSCALE.md, section 11d).
 * Opened from "Share -> Tunnel" (any file) or from a Tailscale profile's "Send a file..." button.
 * Lists the tailnet profiles that may share files and the devices they may send to.
 */
Sheet {
    id: sheet

    property string filePath: ""
    property string fileName: ""
    property string preferredProfile: ""

    signal sent(string profileId, string file, string target)

    function prepare(path, profileId) {
        sheet.filePath = path;
        var slash = path.lastIndexOf("/");
        sheet.fileName = slash >= 0 ? path.substring(slash + 1) : path;
        sheet.preferredProfile = profileId !== undefined ? profileId : "";
        sheet.loadTargets();
    }

    function loadTargets() {
        var list = profiles.all;
        for (var i = 0; i < list.length; i ++) {
            var p = list[i];
            if (p !== undefined && p.tailscale && p.active
                    && (sheet.preferredProfile === "" || p.id === sheet.preferredProfile)) {
                profiles.loadTaildrop(p.id);
                profiles.loadDropTargets(p.id);
            }
        }
    }

    function send(profileId, target) {
        profiles.sendFile(profileId, sheet.filePath, target);
        sheet.sent(profileId, sheet.filePath, target);
        sheet.close();
    }

    Page {
        titleBar: TitleBar {
            title: qsTr("Send via Taildrop") + Retranslate.onLocaleOrLanguageChanged

            dismissAction: ActionItem {
                title: qsTr("Cancel") + Retranslate.onLocaleOrLanguageChanged
                onTriggered: sheet.close()
            }
        }

        ScrollView {
            scrollRole: ScrollRole.Main

            Container {
                horizontalAlignment: HorizontalAlignment.Fill
                topPadding: ui.du(dimens.pad)
                leftPadding: ui.du(dimens.pad)
                rightPadding: ui.du(dimens.pad)
                bottomPadding: ui.du(15)

                Label {
                    text: sheet.fileName
                    textStyle.base: SystemDefaults.TextStyles.TitleText
                    multiline: true
                }
                Label {
                    topMargin: 0
                    text: sheet.filePath
                    textStyle.color: ui.palette.secondaryTextOnPlain
                    multiline: true
                }

                Repeater {
                    model: profiles.all

                    Container {
                        id: profileBlock
                        property variant prof: modelData

                        visible: profileBlock.prof !== undefined && profileBlock.prof.tailscale && profileBlock.prof.active
                                && (sheet.preferredProfile === "" || profileBlock.prof.id === sheet.preferredProfile)
                        horizontalAlignment: HorizontalAlignment.Fill
                        topMargin: ui.du(dimens.pad)

                        Header {
                            title: profileBlock.prof !== undefined ? profileBlock.prof.name : ""
                            subtitle: profileBlock.prof !== undefined && profileBlock.prof.fileSharing
                                    ? qsTr("File sharing is allowed by the tailnet.") + Retranslate.onLocaleOrLanguageChanged
                                    : qsTr("File sharing needs the file-sharing node attribute.") + Retranslate.onLocaleOrLanguageChanged
                        }

                        Label {
                            visible: profileBlock.prof !== undefined && profileBlock.prof.fileSharing
                                    && profileBlock.prof.dropTargets.length === 0
                            text: qsTr("No devices to send to.") + Retranslate.onLocaleOrLanguageChanged
                            textStyle.color: ui.palette.secondaryTextOnPlain
                            multiline: true
                        }

                        Repeater {
                            model: profileBlock.prof !== undefined ? profileBlock.prof.dropTargets : []

                            Container {
                                id: targetRow
                                property variant target: modelData
                                property string profileId: profileBlock.prof !== undefined ? profileBlock.prof.id : ""

                                horizontalAlignment: HorizontalAlignment.Fill
                                topMargin: ui.du(1)
                                layout: StackLayout {
                                    orientation: LayoutOrientation.LeftToRight
                                }
                                Container {
                                    verticalAlignment: VerticalAlignment.Center
                                    layoutProperties: StackLayoutProperties {
                                        spaceQuota: 1
                                    }
                                    Label {
                                        text: targetRow.target.name
                                        bottomMargin: 0
                                    }
                                    Label {
                                        topMargin: 0
                                        text: targetRow.target.address + ":" + targetRow.target.port
                                        textStyle.base: SystemDefaults.TextStyles.SubtitleText
                                        textStyle.color: ui.palette.secondaryTextOnPlain
                                    }
                                }
                                Button {
                                    text: qsTr("Send") + Retranslate.onLocaleOrLanguageChanged
                                    onClicked: sheet.send(targetRow.profileId, targetRow.target.name)
                                }
                            }
                        }
                    }
                }
            }
        }
    }
}
