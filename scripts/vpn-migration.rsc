# OptiWize - moves a router from L2TP to OpenVPN and never leaves it without a way back.
#
# This file only prepares: it checks the router, creates the "orchestrator" OpenVPN
# interface switched off, then adds the "vpn-migration" script and its scheduler.
# The script does the rest. Its phase is written in the comment of the scheduler, which
# runs at every boot and every minute: a reboot, a power cut or an error at any point
# resumes from there.
#
#   probe   L2TP on.  OpenVPN is switched on and has to come up.
#   switch  L2TP off. The platform has to answer a ping through OpenVPN.
#   back    L2TP on again. OpenVPN goes off only once L2TP is up. Until then both stay on,
#           and the first one that works brings the router back.
#
# RouterOS does not write a change to disk at once, and a power cut may lose the last
# ones. So the scheduler goes away only in a run that found everything already in place,
# changed nothing, waited one minute and then verified it.
#
# An interface is switched on only when it is off: "set disabled=no" restarts one that
# is already on.
#
# The password is never written here nor in the script: it is copied from one interface
# to the other.
{
    :local tag "#orchestrator | VPN migration - "
    :local l2tp [/interface l2tp-client find name="l2tp-cloudtik"]
    :local ovpn [/interface ovpn-client find name="orchestrator"]
    :local sched [/system scheduler find name="vpn-migration"]
    :local go true

    :if ([:len $l2tp] = 0) do={
        :set go false
        /log info ($tag . "no l2tp-cloudtik interface, nothing to do")
    }

    # A second launch leaves alone a migration in progress: both the script and its enabled
    # scheduler are there. Anything less, or a scheduler of the previous version of this
    # file, which has no such comment, is replaced.
    :if ($go && [:len $sched] > 0 && [:len [/system script find name="vpn-migration"]] > 0) do={
        :if ([/system scheduler get $sched comment] ~ "vpn-migration phase=" && ![/system scheduler get $sched disabled]) do={
            :set go false
            /log info ($tag . "already in progress, nothing to do")
        }
    }

    # With L2TP off and OpenVPN up the switch has already been made: it is only verified, the
    # tunnel is not touched unless the platform does not answer.
    :local phase "probe"
    :if ($go && [:len $ovpn] > 0) do={
        :if ([/interface ovpn-client get $ovpn running] && [/interface l2tp-client get $l2tp disabled]) do={
            :set phase "switch"
            /log info ($tag . "OpenVPN is already in use, only checking that the platform answers")
        }
    }

    # An active rule that names l2tp-cloudtik, directly or through an interface list that does
    # not hold orchestrator too, would not match the OpenVPN interface: the platform could be
    # locked out, and a ping from the router would not show it, because its answer belongs to
    # a connection already open. The firewall belongs to the customer, so stop here. Outgoing
    # rules count only in the filter: a NAT rule for l2tp-cloudtik does not lock anyone out.
    # The menus newer than RouterOS 6.0 are parsed at run time: where they do not exist, a
    # literal reference would keep this whole file from running.
    :if ($go) do={
        :local names {"l2tp-cloudtik"}
        :do {
            :local readLists [:parse ":local o ({}); :foreach m in=[/interface list member find interface=\"l2tp-cloudtik\"] do={ :if (![/interface list member get \$m disabled]) do={ :local l [/interface list member get \$m list]; :if ([:len [/interface list member find interface=\"orchestrator\" list=\$l disabled=no]] = 0) do={ :set o (\$o, \$l) } } }; :return \$o"]
            :set names ($names, [$readLists])
        } on-error={}
        # A list may take its members from another one (include, exclude), and those members are
        # not shown in the member menu. A list built on one found above counts too, unless
        # orchestrator is a member of its own. "nested" holds pairs: a list, one it is built on.
        :local nested ({})
        :do {
            :local readNested [:parse ":local o ({}); :foreach r in=[/interface list find] do={ :local l [/interface list get \$r name]; :if ([:len [/interface list member find interface=\"orchestrator\" list=\$l disabled=no]] = 0) do={ :foreach i in=[:toarray [/interface list get \$r include]] do={ :set o (\$o, \$l, \$i) }; :foreach i in=[:toarray [/interface list get \$r exclude]] do={ :set o (\$o, \$l, \$i) } } }; :return \$o"]
            :set nested [$readNested]
        } on-error={}
        :local more true
        :while ($more) do={
            :set more false
            :local i 0
            :while ($i < [:len $nested]) do={
                :local outer [:pick $nested $i]
                :local inner [:pick $nested ($i + 1)]
                :local hasOuter false
                :local hasInner false
                :foreach n in=$names do={
                    :if ($n = $outer) do={ :set hasOuter true }
                    :if ($n = $inner) do={ :set hasInner true }
                }
                :if ($hasInner && !$hasOuter) do={
                    :set names ($names, $outer)
                    :set more true
                }
                :set i ($i + 2)
            }
        }
        :local found ""
        :foreach menu in={"filter"; "nat"; "mangle"; "raw"} do={
            :foreach field in={"in-interface"; "in-interface-list"; "out-interface"; "out-interface-list"} do={
                :if ($menu = "filter" || $field ~ "^in-") do={
                    :do {
                        # one "value|description" for each active rule that has the field
                        :local m ("/ip firewall " . $menu)
                        :local readRules [:parse (":local o ({}); :local all [" . $m . " find]; :foreach r in=[" . $m . " find where !disabled && " . $field . "~\".\"] do={ :set o (\$o, ([" . $m . " get \$r " . $field . "] . \"|" . $menu . " chain=\" . [" . $m . " get \$r chain] . \" number=\" . [:find \$all \$r] . \" comment=\" . [" . $m . " get \$r comment])) }; :return \$o")]
                        :foreach rule in=[$readRules] do={
                            :local cut [:find $rule "|"]
                            :local v [:pick $rule 0 $cut]
                            # "!name" is a rule for every interface but that one
                            :if ([:pick $v 0 1] = "!") do={ :set v [:pick $v 1 [:len $v]] }
                            :foreach n in=$names do={
                                :if ($n = $v) do={ :set found ($found . " [" . [:pick $rule ($cut + 1) [:len $rule]] . "]") }
                            }
                        }
                    } on-error={
                        # filter/in-interface exists on every version: failing to read it is an error
                        :if ($menu = "filter" && $field = "in-interface") do={ :error "cannot read the firewall" }
                    }
                }
            }
        }
        :if ([:len $found] > 0) do={
            /log error ($tag . "stopped before starting, nothing changed. These firewall rules depend on l2tp-cloudtik:" . $found . ". Make them match the platform address instead of the interface, or disable them, then launch again")
            # Going back from here would also move a router that works.
            :if ($phase = "switch") do={
                /log error ($tag . "OpenVPN is in use and has not been verified. If the panel does not reach this router, enable l2tp-cloudtik and disable orchestrator by hand")
            }
            :error ("firewall rules depend on l2tp-cloudtik:" . $found)
        }
    }

    :if ($go) do={
        :if ([:len [/ppp profile find name="orchestrator-profile"]] = 0) do={
            /ppp profile add name=orchestrator-profile change-tcp-mss=yes use-encryption=yes comment="#orchestrator-autopovisioning-l2tpclient-profile"
        }
        :local server [/interface l2tp-client get $l2tp connect-to]
        :local user [/interface l2tp-client get $l2tp user]
        :local pass [/interface l2tp-client get $l2tp password]
        :if ([:len $ovpn] = 0) do={
            /interface ovpn-client add name=orchestrator connect-to=$server port=1188 user=$user password=$pass profile=orchestrator-profile disabled=yes comment="#orchestrator-autoprovisioning-ovpnclient"
        } else={
            :if (![/interface ovpn-client get $ovpn running]) do={
                /interface ovpn-client set $ovpn connect-to=$server port=1188 user=$user password=$pass profile=orchestrator-profile
            }
        }

        /system scheduler remove [find name="vpn-migration"]
        /system script remove [find name="vpn-migration"]
        /system script add name=vpn-migration source={
            :local tag "#orchestrator | VPN migration - "
            :local mark "#orchestrator vpn-migration phase="
            :local sched [/system scheduler find name="vpn-migration"]
            # One run at a time: the scheduler fires every minute, also during a long run.
            :if ([:len $sched] = 1 && [:len [/system script job find script="vpn-migration"]] < 2) do={
                :local note [/system scheduler get $sched comment]
                :local phase "back"
                :local why "interrupted too many times"
                :local clean false
                :local tries 9
                :do { :set tries ([:tonum [:pick $note ([:len $note] - 1) [:len $note]]] + 1) } on-error={}
                :if ($tries <= 3) do={
                    :if ($note ~ "phase=probe") do={ :set phase "probe" }
                    :if ($note ~ "phase=switch") do={ :set phase "switch" }
                }
                :if ($note ~ "phase=back") do={ :set why "going back took more than one run" }

                # An attempt that cannot be counted is not made: it could repeat forever.
                :do {
                    :if ($phase != "back") do={ /system scheduler set $sched comment=($mark . $phase . " try=" . $tries) }
                } on-error={
                    :set phase "back"
                    :set why "cannot write the phase"
                }

                :do {
                    :local ovpn [/interface ovpn-client find name="orchestrator"]
                    :local l2tp [/interface l2tp-client find name="l2tp-cloudtik"]

                    :if ($phase = "probe") do={
                        /log info ($tag . "trying OpenVPN, L2TP stays on")
                        # time for the script and the scheduler to reach the disk
                        :delay 20s
                        :if ([/interface ovpn-client get $ovpn disabled]) do={ /interface ovpn-client set $ovpn disabled=no }
                        :local n 0
                        :while ($n < 45 && ![/interface ovpn-client get $ovpn running]) do={
                            :delay 2s
                            :set n ($n + 1)
                        }
                        :if ([/interface ovpn-client get $ovpn running]) do={
                            :set phase "switch"
                            /system scheduler set $sched comment=($mark . "switch try=" . $tries)
                            :delay 5s
                        } else={
                            :set phase "back"
                            :set why "OpenVPN did not come up within 90 seconds"
                        }
                    }

                    :if ($phase = "switch") do={
                        :local settled true
                        :if ([/interface ovpn-client get $ovpn disabled]) do={
                            :set settled false
                            /interface ovpn-client set $ovpn disabled=no
                        }
                        :if (![/interface l2tp-client get $l2tp disabled]) do={
                            :set settled false
                            /log info ($tag . "OpenVPN is up, switching L2TP off and checking the platform")
                            /interface l2tp-client set $l2tp disabled=yes
                        }
                        # Nothing had to be changed: one minute for the earlier changes to reach the
                        # disk, and only then the check that lets the scheduler go away.
                        :if ($settled) do={ :delay 60s }
                        # A round takes 5 seconds while the tunnel is up, 2 while it is down: 4 minutes
                        # for a platform that does not answer (the server may hold the old session for
                        # 2 minutes), about a minute and a half for a tunnel that does not come back.
                        :local n 0
                        :local good 0
                        :while ($n < 48 && $good < 3) do={
                            :local got 0
                            :do {
                                :local addr [/ip address find interface="orchestrator"]
                                :if ([:len $addr] > 0) do={
                                    :local target [/ip address get [:pick $addr 0] network]
                                    :set got [/ping $target interface=orchestrator count=3]
                                }
                            } on-error={ :set got 0 }
                            :if ($got > 0) do={ :set good ($good + 1) } else={ :set good 0 }
                            :set n ($n + 1)
                            :if ($good < 3) do={ :delay 2s }
                        }
                        :if ($good < 3) do={
                            :set phase "back"
                            :set why "the platform did not answer through OpenVPN"
                        } else={
                            /system scheduler set $sched comment=($mark . "switch try=0")
                            :if ($settled) do={
                                :set clean true
                                :foreach keep in=[/system scheduler find name="OrchestratorKeepaliveSchedule"] do={
                                    :if ([/system scheduler get $keep disabled]) do={
                                        # one more change to write: the next run closes
                                        :set clean false
                                        /system scheduler set $keep disabled=no
                                        /log info ($tag . "OrchestratorKeepaliveSchedule switched on again")
                                    }
                                }
                                :if ($clean) do={ /log info ($tag . "completed, the router is on OpenVPN and L2TP is off") }
                            } else={
                                /log info ($tag . "the platform answers through OpenVPN, a last check follows")
                            }
                        }
                    }
                } on-error={
                    :set phase "back"
                    :set why "unexpected error"
                    :set clean false
                }

                :if ($phase = "back") do={
                    :local l2tp [/interface l2tp-client find name="l2tp-cloudtik"]
                    :if ([:len $l2tp] > 0) do={
                        # L2TP on first. OpenVPN is touched only when L2TP is up.
                        :local settled true
                        :if ([/interface l2tp-client get $l2tp disabled]) do={
                            :set settled false
                            /interface l2tp-client set $l2tp disabled=no
                        }
                        :if (!($note ~ "phase=back")) do={
                            :do { /system scheduler set $sched comment=($mark . "back") } on-error={}
                        }
                        # The keepalive would switch OpenVPN on again. A run already started needs
                        # up to 15 seconds to end.
                        :foreach keep in=[/system scheduler find name="OrchestratorKeepaliveSchedule"] do={
                            :if (![/system scheduler get $keep disabled]) do={
                                :set settled false
                                /system scheduler set $keep disabled=yes
                                /log warning ($tag . "OrchestratorKeepaliveSchedule switched off, it stays off until a migration succeeds or someone enables it")
                                :delay 15s
                            }
                        }
                        # Up to 90 seconds for L2TP, then 5 more to see that it stays up.
                        :local n 0
                        :while ($n < 45 && ![/interface l2tp-client get $l2tp running]) do={
                            :delay 2s
                            :set n ($n + 1)
                        }
                        :if ([/interface l2tp-client get $l2tp running]) do={ :delay 5s }
                        :if ([/interface l2tp-client get $l2tp running]) do={
                            :foreach ovpn in=[/interface ovpn-client find name="orchestrator"] do={
                                :if (![/interface ovpn-client get $ovpn disabled]) do={
                                    :set settled false
                                    /interface ovpn-client set $ovpn disabled=yes
                                }
                            }
                            :if ($note ~ "both on") do={
                                :set settled false
                                /system scheduler set $sched comment=($mark . "back")
                            }
                            :if ($settled) do={
                                :set clean true
                                /log info ($tag . "the router is on L2TP. It will not try again by itself: launch it again")
                            } else={
                                /log error ($tag . "failed, back on L2TP: " . $why)
                            }
                        } else={
                            :foreach ovpn in=[/interface ovpn-client find name="orchestrator"] do={
                                :if ([/interface ovpn-client get $ovpn disabled]) do={ /interface ovpn-client set $ovpn disabled=no }
                            }
                            # With L2TP down its address is gone, so this answer comes from OpenVPN. The
                            # next run switches L2TP off and verifies as in any other migration.
                            :local got 0
                            :do {
                                :local addr [/ip address find interface="orchestrator"]
                                :if ([:len $addr] > 0) do={
                                    :local target [/ip address get [:pick $addr 0] network]
                                    :set got [/ping $target interface=orchestrator count=3]
                                }
                            } on-error={ :set got 0 }
                            :if ($got = 3) do={
                                /system scheduler set $sched comment=($mark . "switch try=0")
                                /log warning ($tag . "L2TP does not come up and the platform answers through OpenVPN: going on with OpenVPN")
                            } else={
                                :if ($note ~ "both on") do={
                                    # The keepalive is off: a tunnel that is up but still silent after a
                                    # whole run is restarted here. L2TP stays on meanwhile.
                                    :if ($got = 0) do={
                                        :foreach ovpn in=[/interface ovpn-client find name="orchestrator" running] do={
                                            /interface ovpn-client set $ovpn disabled=yes
                                            :delay 5s
                                            /interface ovpn-client set $ovpn disabled=no
                                        }
                                    }
                                } else={
                                    # written once, not at every run
                                    :do { /system scheduler set $sched comment=($mark . "back, both on") } on-error={}
                                    /log error ($tag . "L2TP does not come up either. Both stay on, the first one that works brings the router back. Reason for going back: " . $why)
                                }
                            }
                        }
                    } else={
                        :set clean true
                        :foreach ovpn in=[/interface ovpn-client find name="orchestrator"] do={
                            :if ([/interface ovpn-client get $ovpn disabled]) do={ /interface ovpn-client set $ovpn disabled=no }
                        }
                        # a run going back may have switched it off
                        :foreach keep in=[/system scheduler find name="OrchestratorKeepaliveSchedule"] do={
                            :if ([/system scheduler get $keep disabled]) do={ /system scheduler set $keep disabled=no }
                        }
                        /log error ($tag . "failed: " . $why . ". There is no l2tp-cloudtik to go back to, OpenVPN stays on")
                    }
                }

                # Going back waits its minute here, the switch has done it before its check. Then look
                # again. The removal is done by another job, because a script that removes itself is
                # logged as an error, and by id, so that it never touches what a later launch creates.
                :if ($clean) do={
                    :if ($phase != "switch") do={ :delay 60s }
                    :local l2tp [/interface l2tp-client find name="l2tp-cloudtik"]
                    :local ovpn [/interface ovpn-client find name="orchestrator"]
                    :local still false
                    :if ([:len $l2tp] = 0) do={ :set still true } else={
                        :local l2tpOff [/interface l2tp-client get $l2tp disabled]
                        :local ovpnOff true
                        :local up [/interface l2tp-client get $l2tp running]
                        :if ([:len $ovpn] > 0) do={
                            :set ovpnOff [/interface ovpn-client get $ovpn disabled]
                            :if ($phase = "switch") do={ :set up [/interface ovpn-client get $ovpn running] }
                        }
                        :if ($phase = "switch") do={ :set still ($up && $l2tpOff && !$ovpnOff) } else={ :set still ($up && !$l2tpOff && $ovpnOff) }
                    }
                    :if ($still) do={
                        :local me [/system script find name="vpn-migration"]
                        :execute script=(":delay 1s; /system scheduler remove " . [:tostr [:pick $sched 0]] . "; /system script remove " . [:tostr [:pick $me 0]])
                    }
                }
            }
        }
        /system scheduler add name=vpn-migration start-time=startup interval=1m on-event=vpn-migration comment=("#orchestrator vpn-migration phase=" . $phase . " try=0")
        /log info ($tag . "started")
    }
}
