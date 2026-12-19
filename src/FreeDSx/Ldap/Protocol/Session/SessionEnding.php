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

namespace FreeDSx\Ldap\Protocol\Session;

/**
 * Holds back an end of the session that arrives while a request is processed, until that request has been answered.
 *
 * @internal
 * @author Chad Sikorra <Chad.Sikorra@gmail.com>
 */
class SessionEnding
{
    private bool $isProcessing = false;

    private ?SessionEnd $heldEnd = null;

    /**
     * Marks a request as being processed.
     */
    public function begin(): void
    {
        $this->isProcessing = true;
    }

    /**
     * Holds the end while a request is processed, returning whether it was held.
     */
    public function hold(SessionEnd $end): bool
    {
        if (!$this->isProcessing) {
            return false;
        }
        $this->heldEnd ??= $end;

        return true;
    }

    /**
     * Marks the request as answered, returning the end held meanwhile, if any.
     */
    public function finish(): ?SessionEnd
    {
        $end = $this->heldEnd;
        $this->isProcessing = false;
        $this->heldEnd = null;

        return $end;
    }
}
