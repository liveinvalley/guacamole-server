/*
 * Licensed to the Apache Software Foundation (ASF) under one
 * or more contributor license agreements.  See the NOTICE file
 * distributed with this work for additional information
 * regarding copyright ownership.  The ASF licenses this file
 * to you under the Apache License, Version 2.0 (the
 * "License"); you may not use this file except in compliance
 * with the License.  You may obtain a copy of the License at
 *
 *   http://www.apache.org/licenses/LICENSE-2.0
 *
 * Unless required by applicable law or agreed to in writing,
 * software distributed under the License is distributed on an
 * "AS IS" BASIS, WITHOUT WARRANTIES OR CONDITIONS OF ANY
 * KIND, either express or implied.  See the License for the
 * specific language governing permissions and limitations
 * under the License.
 */

#ifndef GUAC_VNC_AUTH_H
#define GUAC_VNC_AUTH_H

#include "vnc.h"

#include <guacamole/client.h>
#include <rfb/rfbclient.h>
#include <rfb/rfbproto.h>

/**
 * Restricts the given, not yet connected rfbClient to the security types that
 * the connection settings allow. If a certificate authority is specified,
 * this is VeNCrypt with X509Plain only. Otherwise, there is no restriction.
 *
 * @param rfb_client
 *     The rfbClient to restrict.
 *
 * @param settings
 *     The settings of the VNC connection.
 */
void guac_vnc_restrict_security(rfbClient* rfb_client,
        const guac_vnc_settings* settings);

/**
 * Returns whether the security type negotiated by the given rfbClient is
 * allowed by the connection settings. This has to be checked in addition to
 * guac_vnc_restrict_security(), as a server using RFB 3.3 dictates the
 * security type. If the security type is not allowed, this is logged.
 *
 * @param rfb_client
 *     The rfbClient whose security type should be checked.
 *
 * @return
 *     Non-zero if the security type is allowed, zero otherwise.
 */
int guac_vnc_security_allowed(rfbClient* rfb_client);

/**
 * Removes the temporary file holding the certificate(s) of the certificate
 * authority, if there is one.
 *
 * @param client
 *     The guac_client associated with the VNC connection.
 */
void guac_vnc_remove_ca_cert_file(guac_client* client);

/**
 * Callback which is invoked by libVNCServer when it needs to read the user's
 * VNC password. As this user's password, if any, will be stored in the
 * connection settings, this function does nothing more than return that value.
 *
 * @param client
 *     The rfbClient associated with the VNC connection requiring the password.
 *
 * @return
 *     The password to provide to the VNC server, or NULL if the negotiated
 *     security type is not allowed.
 */
char* guac_vnc_get_password(rfbClient* client);

#ifdef ENABLE_VNC_GENERIC_CREDENTIALS
/**
 * Callback which is invoked by libVNCServer when it needs to read the user's
 * VNC credentials.  The credentials are stored in the connection settings,
 * so they will be retrieved from that. If X.509 credentials are requested, the
 * certificate(s) of the certificate authority are provided in a temporary file,
 * which must be removed with guac_vnc_remove_ca_cert_file().
 * 
 * @param client
 *     The rfbClient associated with the VNC connection requiring the
 *     authentication.
 * 
 * @param credentialType
 *     The credential type being requested, as defined by the libVNCclient
 *     code in the rfbclient.h header.
 * 
 * @return
 *     The rfbCredential object that contains the required credentials, or
 *     NULL if they cannot be provided.
 */
rfbCredential* guac_vnc_get_credentials(rfbClient* client, int credentialType);
#endif

#endif

