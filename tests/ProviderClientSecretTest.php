<?php

/**
 * ---------------------------------------------------------------------
 * SingleSignOn is a plugin which allows to use SSO for auth
 * ---------------------------------------------------------------------
 * Copyright (C) 2026 Edgard
 * This program is free software: you can redistribute it and/or modify
 * it under the terms of the GNU General Public License as published by
 * the Free Software Foundation, either version 3 of the License, or
 * (at your option) any later version.
 * This program is distributed in the hope that it will be useful,
 * but WITHOUT ANY WARRANTY; without even the implied warranty of
 * MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
 * GNU General Public License for more details.
 * You should have received a copy of the GNU General Public License
 * along with this program.  If not, see <http://www.gnu.org/licenses/>.
 * ---------------------------------------------------------------------
 * @copyright Copyright © 2021 - 2026 Edgard
 * @license   http://www.gnu.org/licenses/gpl.txt GPLv3+
 * @link      https://github.com/edgardmessias/glpi-singlesignon/
 * ---------------------------------------------------------------------
 */

declare(strict_types=1);

namespace GlpiPlugin\Singlesignon\Tests;

use GlpiPlugin\Singlesignon\Provider;

use GLPIKey;

class ProviderClientSecretTest extends PluginTestCase
{
    public function testClientSecretIsStoredEncrypted(): void
    {
        $provider = $this->createProvider(['client_secret' => 'my-client-secret']);

        $stored = $provider->fields['client_secret'];
        $this->assertNotSame('my-client-secret', $stored);
        $this->assertTrue(Provider::isEncryptedSecret($stored));
        $this->assertSame('my-client-secret', (new GLPIKey())->decrypt($stored));
        $this->assertSame('my-client-secret', $provider->getClientSecret());
    }

    public function testEmptySecretOnUpdateKeepsStoredSecret(): void
    {
        $provider = $this->createProvider(['client_secret' => 'my-client-secret']);
        $stored = $provider->fields['client_secret'];

        $this->assertTrue($provider->update([
            'id'            => $provider->getID(),
            'name'          => 'Renamed provider',
            'type'          => 'generic',
            'client_id'     => 'client-id',
            'client_secret' => '',
            'url_authorize' => 'https://idp.example/authorize',
            'url_access_token' => 'https://idp.example/token',
            'url_resource_owner_details' => 'https://idp.example/userinfo',
        ]));
        $this->assertTrue($provider->getFromDB($provider->getID()));

        $this->assertSame('Renamed provider', $provider->fields['name']);
        $this->assertSame($stored, $provider->fields['client_secret']);
    }

    public function testUnchangedSecretIsNotEncryptedAgain(): void
    {
        $provider = $this->createProvider(['client_secret' => 'my-client-secret']);
        $stored = $provider->fields['client_secret'];

        $this->assertTrue($provider->update([
            'id'            => $provider->getID(),
            'name'          => 'PHPUnit provider',
            'type'          => 'generic',
            'client_id'     => 'client-id',
            'client_secret' => 'my-client-secret',
            'url_authorize' => 'https://idp.example/authorize',
            'url_access_token' => 'https://idp.example/token',
            'url_resource_owner_details' => 'https://idp.example/userinfo',
        ]));
        $this->assertTrue($provider->getFromDB($provider->getID()));

        $this->assertSame($stored, $provider->fields['client_secret']);
    }

    public function testNewSecretIsEncrypted(): void
    {
        $provider = $this->createProvider(['client_secret' => 'my-client-secret']);

        $this->assertTrue($provider->update([
            'id'            => $provider->getID(),
            'name'          => 'PHPUnit provider',
            'type'          => 'generic',
            'client_id'     => 'client-id',
            'client_secret' => 'rotated-secret',
            'url_authorize' => 'https://idp.example/authorize',
            'url_access_token' => 'https://idp.example/token',
            'url_resource_owner_details' => 'https://idp.example/userinfo',
        ]));
        $this->assertTrue($provider->getFromDB($provider->getID()));

        $this->assertTrue(Provider::isEncryptedSecret($provider->fields['client_secret']));
        $this->assertSame('rotated-secret', $provider->getClientSecret());
    }

    public function testAlreadyEncryptedSecretIsKeptOnAdd(): void
    {
        $encrypted = (new GLPIKey())->encrypt('cloned-secret');
        $provider = $this->createProvider(['client_secret' => $encrypted]);

        $this->assertSame($encrypted, $provider->fields['client_secret']);
        $this->assertSame('cloned-secret', $provider->getClientSecret());
    }

    public function testClearTextIsNotDetectedAsEncrypted(): void
    {
        // 32 alphanumeric characters: valid base64, like a Keycloak client secret
        $this->assertFalse(Provider::isEncryptedSecret('abcdefghijklmnopqrstuvwxyzABCDEF'));
        $this->assertFalse(Provider::isEncryptedSecret('my-client-secret'));
        $this->assertFalse(Provider::isEncryptedSecret(''));
    }

    public function testClientSecretIsASecuredField(): void
    {
        $this->assertContains(
            'glpi_plugin_singlesignon_providers.client_secret',
            (new GLPIKey())->getFields(),
        );
    }

    public function testClientSecretIsUndisclosedAndNotInHistory(): void
    {
        $fields = ['id' => 1, 'client_secret' => 'value'];
        Provider::unsetUndisclosedFields($fields);
        $this->assertArrayNotHasKey('client_secret', $fields);

        $this->assertContains('client_secret', (new Provider())->history_blacklist);
    }
}
