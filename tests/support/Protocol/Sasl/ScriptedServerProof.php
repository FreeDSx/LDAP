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

namespace Tests\Support\FreeDSx\Ldap\Protocol\Sasl;

/**
 * How a scripted server that accepts every SASL bind proves that it knows the password.
 */
enum ScriptedServerProof: string
{
    case WithTheSuccess = 'with-the-success';

    case AheadOfTheSuccess = 'ahead-of-the-success';

    case Wrong = 'wrong';

    case Missing = 'missing';

    case MissingWithTheWholeExchange = 'missing-with-the-whole-exchange';
}
