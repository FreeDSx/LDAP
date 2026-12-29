<?php

declare(strict_types=1);

/**
 * This file is part of the FreeDSx LDAP package.
 *
 * (c) Chad Sikorra <Chad.Sikorra@gmail.com>
 *
 * For the full copyright and license information, please view the LICENSE
 * file that was distributed with this source code.
 */

namespace Tests\Integration\FreeDSx\Ldap\Concern;

use FreeDSx\Ldap\Exception\NoticeOfDisconnectException;
use FreeDSx\Ldap\Exception\OperationException;
use FreeDSx\Ldap\LdapClient;
use FreeDSx\Ldap\Operation\ResultCode;

/**
 * Opens sessions besides the test's own, and asks what they are answered.
 */
trait ClientSessionTrait
{
    abstract protected function buildClient(string $transport): LdapClient;

    /**
     * Opens a connection bound as one of the seeded accounts, or anonymous without a DN.
     */
    protected function openConnection(
        ?string $dn,
        string $password = '12345',
    ): LdapClient {
        $client = $this->buildClient('tcp');

        if ($dn !== null) {
            $client->bind(
                $dn,
                $password,
            );
        }

        return $client;
    }

    protected static function sees(
        LdapClient $client,
        string $dn,
    ): bool {
        try {
            return $client->read($dn) !== null;
        } catch (OperationException $e) {
            if ($e->getCode() !== ResultCode::INSUFFICIENT_ACCESS_RIGHTS) {
                throw $e;
            }

            return false;
        }
    }

    protected static function assertEndedWithInvalidCredentials(LdapClient $session): void
    {
        try {
            $session->whoami();
            self::fail('The session should have been ended with a notice of disconnection.');
        } catch (NoticeOfDisconnectException $e) {
            self::assertSame(
                ResultCode::INVALID_CREDENTIALS,
                $e->getCode(),
            );
        }
    }
}
