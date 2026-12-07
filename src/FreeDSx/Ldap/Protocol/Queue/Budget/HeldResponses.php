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

namespace FreeDSx\Ldap\Protocol\Queue\Budget;

use FreeDSx\Ldap\Protocol\LdapMessageRequest;

use function intdiv;

/**
 * Starts what each response one connection collects before writing it holds, under the identity it is bound as.
 *
 * @internal
 *
 * @author Chad Sikorra <Chad.Sikorra@gmail.com>
 */
readonly class HeldResponses
{
    /**
     * @param int $limit the bytes the process may hold, or 0 for no limit.
     */
    public function __construct(
        private RequestBudget $budget,
        private int $limit,
        private IdentityShare $share,
        private HeldRequests $requests,
    ) {}

    /**
     * What a response about to be collected holds, counted under the identity the connection is bound as now.
     *
     * @param ?BudgetReservation $kept what the operation keeps between its requests, held while it is answered.
     */
    public function start(
        LdapMessageRequest $answering,
        ?BudgetReservation $kept = null,
    ): HeldResponse {
        $share = $this->share->current();

        // Kept before a rebind, it is held under another identity's share.
        $keptBytes = $kept !== null && $kept->isUnder($share)
            ? $kept->bytes()
            : 0;

        return new HeldResponse(
            $this->budget,
            $this->limit,
            $share,
            $this->requests->heldBy($answering) + $keptBytes,
        );
    }

    /**
     * Reserves bytes kept between requests only while half the limit and the identity's share stay free.
     */
    public function reserveKept(int $bytes): ?BudgetReservation
    {
        $share = $this->share->current();

        return $this->budget->reserveIfFits(
            $bytes,
            intdiv(
                $this->limit,
                2,
            ),
            new BudgetShare(
                $share->key,
                intdiv(
                    $share->limit,
                    2,
                ),
            ),
        );
    }
}
