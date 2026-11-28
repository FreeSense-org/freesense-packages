--- interface.c.orig
+++ interface.c
@@ -509,13 +509,14 @@
         {
             bridge_interface = &bridge->interface_list[interface_index];
 
-            // If the inbound interface is not dynamic, activate it
-            if (bridge_interface->inbound_configuration != INTERFACE_CONFIG_DYNAMIC)
+            // Activate only configured static or forced inbound directions.
+            if (bridge_interface->inbound_configuration == INTERFACE_CONFIG_STATIC ||
+                bridge_interface->inbound_configuration == INTERFACE_CONFIG_FORCED)
             {
                 interface_activate_inbound(bridge_interface);
             }
 
-            // If the outbound interface is dynamic, register it, otherwise activate it
+            // Register dynamic outbound interest and immediately activate static outbound.
             if (bridge_interface->outbound_configuration == INTERFACE_CONFIG_DYNAMIC)
             {
                 if (bridge->family == AF_INET)
@@ -527,7 +528,7 @@
                     mld_register_interface(bridge_interface);
                 }
             }
-            else
+            else if (bridge_interface->outbound_configuration == INTERFACE_CONFIG_STATIC)
             {
                 interface_activate_outbound(bridge_interface);
             }
