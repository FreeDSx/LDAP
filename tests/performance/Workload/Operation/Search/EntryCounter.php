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

namespace Tests\Performance\FreeDSx\Ldap\Workload\Operation\Search;

use FreeDSx\Ldap\Control\Control;
use FreeDSx\Ldap\Exception\OperationException;
use FreeDSx\Ldap\LdapClient;
use FreeDSx\Ldap\Operation\Request\SearchRequest;
use FreeDSx\Ldap\Operation\ResultCode;

/**
 * Sends a search and counts the entries it delivers without holding them.
 */
final readonly class EntryCounter
{
    /**
     * @throws OperationException
     */
    public function count(
        LdapClient $client,
        SearchRequest $request,
        Control ...$controls,
    ): int {
        $delivered = 0;
        $request->useEntryHandler(static function () use (&$delivered): void {
            $delivered++;
        });

        try {
            $client->search(
                $request,
                ...$controls,
            );
        } catch (OperationException $e) {
            if ($e->getCode() !== ResultCode::SIZE_LIMIT_EXCEEDED) {
                throw $e;
            }
        }

        return $delivered;
    }
}
