using System;
using System.Net;
using System.Net.Sockets;
using Lextm.SharpSnmpLib;
using Lextm.SharpSnmpLib.Messaging;
using Lextm.SharpSnmpLib.Security;

class Program
{
    static void Main()
    {
  

var users = new UserRegistry();

// Add a user
users.Add(new OctetString("myUser"), DefaultPrivacyProvider.DefaultPair); 

        using (var udp = new UdpClient(5555))
        {
            Console.WriteLine("Listening on UDP 161...");
            IPEndPoint remoteEP = new IPEndPoint(IPAddress.Any, 0);

            while (true)
            {
                var data = udp.Receive(ref remoteEP);

                // Decode incoming SNMP message
                ISnmpMessage message = MessageFactory.ParseMessages(data, 0, data.Length,users)[0];

                if (message.Pdu().TypeCode == SnmpType.GetRequestPdu)
                {

 // Build response variable list according to requested OIDs.
            // For demo: always return sysDescr.0 for any GET
            var responseVars = new List<Variable>();

            foreach (var v in message.Variables()) // extension method Variables() exists
            {
                var oid = v.Id.ToString();
                Console.WriteLine($"Requested OID: {oid}");

                // Example mapping
                if (oid == "1.3.6.1.2.1.1.1.0") // sysDescr.0
                {
                    responseVars.Add(new Variable(v.Id, new OctetString("MyAgent v1")));
                }
                else if (oid == "1.3.6.1.2.1.1.3.0") // sysUpTime
                {
                    // TimeTicks is stored as uint32 value
                    responseVars.Add(new Variable(v.Id, new TimeTicks((uint)Environment.TickCount & 0xFFFFFFFFu)));
                }
                else
                {
                    // If unknown, return noSuchObject or same value depending on policy
                    responseVars.Add(new Variable(v.Id, v.Data)); // echo back or set NoSuchObject in PDU via error codes
                }
            }

            // Build ResponseMessage
            // For SNMPv1/v2c: use convenient constructor:
            // ResponseMessage(int requestId, VersionCode version, OctetString community, ErrorCode errorStatus, int errorIndex, IList<Variable> variables)
            // Note: request.RequestId and request.Version are available as extension methods/properties.
            var reqId = message.RequestId();                    // int
            var ver = message.Version;                        // VersionCode
            var community = message.Community();              // OctetString (for v1/v2c); ignored for v3
            var errorStatus = ErrorCode.NoError;
            var errorIndex = 0;

            var response = new ResponseMessage(reqId,
                ver,
                community,
                errorStatus,
                errorIndex,
                responseVars as IList<Variable>);

            // Serialize and send
            var respBytes = response.ToBytes();
            udp.Send(respBytes, respBytes.Length, remoteEP);
            Console.WriteLine($"Sent response to {remoteEP}");
                   // var responseBytes = responsePdu.ToBytes();
                   // udp.Send(responseBytes, responseBytes.Length, remoteEP);
                }
            }
        }
    }
}
