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

namespace FreeDSx\Ldap\Server\ServerRunner\Fiber\Signals;

use Closure;

/**
 * Leaves every signal to end the process at once.
 *
 * @internal
 *
 * @author Chad Sikorra <Chad.Sikorra@gmail.com>
 */
class NoServerSignals implements ServerSignalsInterface
{
    public function listen(
        Closure $onShutdown,
        Closure $onReload,
    ): void {}

    public function endWait(): void {}

    public function restore(): void {}
}
